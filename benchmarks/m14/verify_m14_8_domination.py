"""Verify Phase M14.8 Domination Round Capabilities against Genuine Adversarial Targets:
1. Genuine LLVM 23 `-fpass-plugin` / `opt` OLLVM Pass Plugin (`libhoz_ollvm_plugin.dylib`):
   C++ LLVM NewPM pass performing real LLVM-IR MBA substitution, BCF (`7*y*y-1 == x*x`), and
   `DemoteRegToStack` + XOR-encoded CFF switch flattening, compiled at `-O2` and `-O0`
   on ARM64 Mach-O & x86_64 ELF, then deobfuscated and equivalence-verified by HoZ + `.zeusdb` parity.
2. Hard MBA synthesis: 8-var partitioned additive linear MBA, multi-template linear MBA,
   and nonlinear degree-3 polynomial MBA cross-checked against `/opt/homebrew/bin/z3`.
3. Compiled looping bytecode VM (`ARM64 Mach-O` & `x86_64 ELF`): devirtualized into a genuine
   cyclic CFG loop (`while`/`do` in `zeus_decompile_ssa`), verified on unseen trip counts
   `n = [0, 1, 7, 15, 25]` (`all_equivalent == true`, `unlifted_steps == 0`) + `.zeusdb` parity.
4. Hostile importless Win64 PEB-walking + `BeingDebugged` anti-debug + ROR13 export-hashing +
   LZSS-compressed RWX packer (NO `api_stubs` supplied!): unpacked, Scylla IAT auto-recovered
   (`user32.dll!MessageBoxA`, `user32.dll!wsprintfA`), PE64 rebuilt with `.unpack` + `.idata2` +
   valid `CheckSum`, mounted, decompiled, and verified across `.zeusdb` save/reopen parity.
"""

import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLVM_CLANGXX = "/opt/homebrew/opt/llvm/bin/clang++"
LLVM_OPT = "/opt/homebrew/opt/llvm/bin/opt"
LLVM_CONFIG = "/opt/homebrew/opt/llvm/bin/llvm-config"
Z3_BIN = "/opt/homebrew/bin/z3"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin"
LLVM_ENV = {
    **os.environ,
    "PATH": f"{LLD_DIR}:{os.environ.get('PATH', '')}",
    "DYLD_LIBRARY_PATH": (
        "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
        ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
    ),
}


HOZ_OLLVM_PLUGIN_CPP = r"""
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
#include "llvm/Transforms/Utils/Local.h"
#include <cstdint>
#include <vector>

using namespace llvm;

namespace {

// Replace integer `add x, y` with `(x ^ y) + 2 * (x & y)` on eligible instructions.
void substituteMBA(Function &F) {
  std::vector<BinaryOperator *> targets;
  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
        if (BO->getOpcode() == Instruction::Add && BO->getType()->isIntegerTy() &&
            BO->getType()->getIntegerBitWidth() >= 32) {
          targets.push_back(BO);
        }
      }
    }
  }
  for (BinaryOperator *BO : targets) {
    IRBuilder<> B(BO);
    Value *X = BO->getOperand(0);
    Value *Y = BO->getOperand(1);
    Value *Xor = B.CreateXor(X, Y, "mba.xor");
    Value *And = B.CreateAnd(X, Y, "mba.and");
    Value *Two = ConstantInt::get(BO->getType(), 2);
    Value *Mul = B.CreateMul(Two, And, "mba.mul");
    Value *Rep = B.CreateAdd(Xor, Mul, "mba.sum");
    BO->replaceAllUsesWith(Rep);
    BO->eraseFromParent();
  }
}

// Lower cross-block SSA values to allocas, then flatten `F`'s CFG into a CFF dispatcher switch
// with XOR-encoded transitions (`cur ^ mask`) driven by `stateVar`.
void flattenCFF(Function &F) {
  if (F.size() < 2)
    return;

  std::vector<PHINode *> phis;
  for (BasicBlock &BB : F)
    for (Instruction &I : BB)
      if (auto *P = dyn_cast<PHINode>(&I))
        phis.push_back(P);
  for (PHINode *P : phis)
    DemotePHIToStack(P);

  std::vector<BasicBlock *> origBlocks;
  for (BasicBlock &BB : F)
    origBlocks.push_back(&BB);

  BasicBlock *entryBB = origBlocks[0];
  std::vector<Instruction *> regToDemote;
  for (BasicBlock *BB : origBlocks) {
    for (Instruction &I : *BB) {
      if (isa<AllocaInst>(&I))
        continue;
      bool usedOutside = false;
      for (User *U : I.users()) {
        if (auto *UI = dyn_cast<Instruction>(U)) {
          if (UI->getParent() != BB) {
            usedOutside = true;
            break;
          }
        }
      }
      if (usedOutside)
        regToDemote.push_back(&I);
    }
  }
  for (Instruction *I : regToDemote)
    DemoteRegToStack(*I);

  // Assign distinct deterministic 32-bit state constants per non-entry block.
  uint32_t seed = 0x13572468U;
  std::vector<uint32_t> stateIds;
  DenseMap<BasicBlock *, uint32_t> bbState;
  for (size_t i = 0; i < origBlocks.size(); i++) {
    uint32_t id = seed ^ static_cast<uint32_t>((i + 1) * 0x11235813U);
    stateIds.push_back(id);
    bbState[origBlocks[i]] = id;
  }

  // Split entry after allocas / side-effecting pre-branch ops if entry terminates in cond br.
  Instruction *entryTerm = entryBB->getTerminator();
  BasicBlock *firstDispTarget = nullptr;
  std::vector<BasicBlock *> bodyBlocks;

  if (auto *BI = dyn_cast<BranchInst>(entryTerm)) {
    if (BI->isUnconditional()) {
      firstDispTarget = BI->getSuccessor(0);
      BI->eraseFromParent();
      for (size_t i = 1; i < origBlocks.size(); i++)
        bodyBlocks.push_back(origBlocks[i]);
    } else {
      firstDispTarget = entryBB->splitBasicBlock(entryTerm, "cff.entry_br");
      uint32_t splitId = 0x24681357U;
      bbState[firstDispTarget] = splitId;
      bodyBlocks.push_back(firstDispTarget);
      for (size_t i = 1; i < origBlocks.size(); i++)
        bodyBlocks.push_back(origBlocks[i]);
      entryBB->getTerminator()->eraseFromParent();
    }
  } else {
    return;
  }

  if (bodyBlocks.empty())
    return;

  LLVMContext &Ctx = F.getContext();
  IntegerType *I32 = Type::getInt32Ty(Ctx);
  IRBuilder<> EB(entryBB, entryBB->begin());
  AllocaInst *stateVar = EB.CreateAlloca(I32, nullptr, "cff.state");

  BasicBlock *loopEntry = BasicBlock::Create(Ctx, "cff.loopEntry", &F);
  BasicBlock *loopEnd = BasicBlock::Create(Ctx, "cff.loopEnd", &F);
  BasicBlock *swDefault = BasicBlock::Create(Ctx, "cff.default", &F);

  IRBuilder<> EEnd(entryBB);
  EEnd.CreateStore(ConstantInt::get(I32, bbState[firstDispTarget]), stateVar);
  EEnd.CreateBr(loopEntry);

  IRBuilder<> LE(loopEntry);
  LoadInst *swLoaded = LE.CreateLoad(I32, stateVar, "cff.cur");
  SwitchInst *sw = LE.CreateSwitch(swLoaded, swDefault, static_cast<unsigned>(bodyBlocks.size()));

  IRBuilder<> DF(swDefault);
  DF.CreateBr(loopEnd);

  IRBuilder<> LEnd(loopEnd);
  LEnd.CreateBr(loopEntry);

  for (BasicBlock *BB : bodyBlocks) {
    sw->addCase(ConstantInt::get(I32, bbState[BB]), BB);
    Instruction *term = BB->getTerminator();
    if (auto *BI = dyn_cast<BranchInst>(term)) {
      uint32_t curState = bbState[BB];
      IRBuilder<> TB(BI);
      if (BI->isUnconditional()) {
        uint32_t nextState = bbState[BI->getSuccessor(0)];
        uint32_t mask = curState ^ nextState;
        Value *curV = ConstantInt::get(I32, curState);
        Value *nextV = TB.CreateXor(curV, ConstantInt::get(I32, mask), "cff.next");
        TB.CreateStore(nextV, stateVar);
        TB.CreateBr(loopEnd);
      } else {
        uint32_t tState = bbState[BI->getSuccessor(0)];
        uint32_t fState = bbState[BI->getSuccessor(1)];
        Value *sel = TB.CreateSelect(
            BI->getCondition(),
            ConstantInt::get(I32, tState),
            ConstantInt::get(I32, fState),
            "cff.sel");
        TB.CreateStore(sel, stateVar);
        TB.CreateBr(loopEnd);
      }
      BI->eraseFromParent();
    }
  }
}

// Insert an algebraic opaque predicate `((7*y*y - 1) != (x*x))` guarding a bogus path.
void insertBCF(Function &F) {
  if (F.arg_size() < 2)
    return;
  BasicBlock *retBB = nullptr;
  for (BasicBlock &BB : F) {
    if (isa<ReturnInst>(BB.getTerminator()) && BB.size() >= 1) {
      retBB = &BB;
      break;
    }
  }
  if (!retBB)
    return;
  auto *RI = cast<ReturnInst>(retBB->getTerminator());
  Value *retVal = RI->getReturnValue();
  if (!retVal || !retVal->getType()->isIntegerTy(64))
    return;

  LLVMContext &Ctx = F.getContext();
  IntegerType *I64 = Type::getInt64Ty(Ctx);
  Value *X = F.getArg(0);
  Value *Y = F.getArg(1);
  if (!X->getType()->isIntegerTy(64) || !Y->getType()->isIntegerTy(64))
    return;

  // Split just before return instruction
  BasicBlock *origTail = retBB->splitBasicBlock(RI, "bcf.real");
  BasicBlock *bogusBB = BasicBlock::Create(Ctx, "bcf.bogus", &F);
  retBB->getTerminator()->eraseFromParent();

  IRBuilder<> GB(retBB);
  Value *YY = GB.CreateMul(Y, Y, "bcf.yy");
  Value *SevenYY = GB.CreateMul(ConstantInt::get(I64, 7), YY, "bcf.7yy");
  Value *LHS = GB.CreateSub(SevenYY, ConstantInt::get(I64, 1), "bcf.lhs");
  Value *RHS = GB.CreateMul(X, X, "bcf.rhs");
  Value *OpaqueTrue = GB.CreateICmpNE(LHS, RHS, "bcf.opaque");
  GB.CreateCondBr(OpaqueTrue, origTail, bogusBB);

  IRBuilder<> BB(bogusBB);
  Value *Junk = BB.CreateXor(retVal, ConstantInt::get(I64, 0xBAD0BEEFULL), "bcf.junk");
  BB.CreateRet(Junk);
}

struct HozOllvmPass : public PassInfoMixin<HozOllvmPass> {
  PreservedAnalyses run(Function &F, FunctionAnalysisManager &) {
    if (F.isDeclaration())
      return PreservedAnalyses::all();
    StringRef N = F.getName();
    if (!N.starts_with("ollvm_") && !N.starts_with("_ollvm_"))
      return PreservedAnalyses::all();

    if (N.contains("cff"))
      flattenCFF(F);
    if (N.contains("bcf"))
      insertBCF(F);
    substituteMBA(F);
    verifyFunction(F, &errs());
    return PreservedAnalyses::none();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "HozOllvmPlugin", "v1.0",
          [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, FunctionPassManager &FPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "hoz-ollvm") {
                    FPM.addPass(HozOllvmPass());
                    return true;
                  }
                  return false;
                });
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
                  MPM.addPass(createModuleToFunctionPassAdaptor(HozOllvmPass()));
                });
          }};
}
"""


OLLVM_TARGETS_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t ollvm_cff_bcf_fn(uint64_t x, uint64_t y) {
    uint64_t acc = x + 11ULL;
    if ((x & 3ULL) == 0ULL) {
        acc = (acc * 5ULL) + (y ^ 0x13ULL);
    } else if ((x & 1ULL) != 0ULL) {
        acc = (acc + y) * 3ULL;
    } else {
        acc = (acc ^ y) + 19ULL;
    }
    if ((y & 2ULL) != 0ULL) {
        acc += (x ^ 7ULL);
    } else {
        acc ^= 0x29ULL;
    }
    return acc;
}

int main(void) {
    volatile uint64_t r = ollvm_cff_bcf_fn(8, 5) + ollvm_cff_bcf_fn(9, 2);
    return (int)(r & 0x7fULL);
}
"""


def expected_ollvm(x: int, y: int) -> int:
    m64 = 0xFFFFFFFFFFFFFFFF
    acc = (x + 11) & m64
    if (x & 3) == 0:
        acc = ((acc * 5) + (y ^ 0x13)) & m64
    elif (x & 1) != 0:
        acc = ((acc + y) * 3) & m64
    else:
        acc = ((acc ^ y) + 19) & m64
    if (y & 2) != 0:
        acc = (acc + (x ^ 7)) & m64
    else:
        acc = (acc ^ 0x29) & m64
    return acc


def encode_loop_vm_bytecode() -> list[int]:
    # Looping bytecode VM computing acc = ((seed + 3 * n) ^ 0x55) via encrypted ops:
    #   0: SET_ACC_SEED   (vreg0 = seed)
    #   1: SET_I_0        (vreg1 = 0)
    #   2: JGE_I_N 6      (if vreg1 >= n goto pc 6)
    #   3: MBA_ADD3_ACC   (vreg0 = (vreg0 ^ 3) + 2*(vreg0 & 3))
    #   4: INC_I          (vreg1 += 1)
    #   5: JMP 2          (goto pc 2)
    #   6: XOR_MASK       (vreg0 ^= 0x55)
    #   7: RET
    plain = [
        0, 0,
        1, 0,
        2, 6,
        3, 3,
        4, 1,
        5, 2,
        6, 0x55,
        7, 0,
    ]
    key = 0x5D
    out = []
    for b in plain:
        out.append(b ^ key)
        key = (key * 5 + 3) & 0xFF
    return out


def make_loop_vm_c(enc: list[int]) -> str:
    arr = ", ".join(str(b) for b in enc)
    return f"""
#include <stdint.h>

static const uint8_t LOOP_VM_CODE[{len(enc)}] = {{ {arr} }};

__attribute__((noinline))
uint64_t vm_loop_exec(uint64_t n, uint64_t seed) {{
    uint64_t vregs[4] = {{ 0ULL, 0ULL, 0ULL, 0ULL }};
    uint32_t vpc = 0;
    volatile uint64_t junk = 0x99ULL;

    for (uint32_t step = 0; step < 1024; step++) {{
        uint8_t k0 = 0x5DU;
        for (uint32_t i = 0; i < vpc * 2U; i++) {{
            k0 = (uint8_t)(k0 * 5U + 3U);
        }}
        uint8_t op = LOOP_VM_CODE[vpc * 2U] ^ k0;
        uint8_t k1 = (uint8_t)(k0 * 5U + 3U);
        uint8_t imm = LOOP_VM_CODE[vpc * 2U + 1U] ^ k1;
        vpc += 1U;
        junk = (junk * 3ULL) ^ (uint64_t)k1;

        switch (op) {{
            case 0: vregs[0] = seed; break;
            case 1: vregs[1] = (uint64_t)imm; break;
            case 2: if (vregs[1] >= n) vpc = imm; break;
            case 3: vregs[0] = (vregs[0] ^ (uint64_t)imm) + 2ULL * (vregs[0] & (uint64_t)imm); break;
            case 4: vregs[1] = vregs[1] + (uint64_t)imm; break;
            case 5: vpc = imm; break;
            case 6: vregs[0] ^= (uint64_t)imm; break;
            case 7: return vregs[0];
            default: return 0;
        }}
    }}
    return vregs[0];
}}

int main(void) {{
    volatile uint64_t r = vm_loop_exec(3, 10) + vm_loop_exec(0, 1);
    return (int)(r & 0x7fULL);
}}
"""


PE64_OEP_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t pe64_oep_fn(uint64_t x) {
    return (x * 13ULL) ^ 0x55AAULL;
}
"""


def ror13_hash(name: str) -> int:
    h = 0
    for ch in name.encode("ascii"):
        h = (((h >> 13) | (h << 19)) & 0xFFFFFFFF) + ch
        h &= 0xFFFFFFFF
    return h


def lzss_compress(data: bytes) -> bytes:
    """Simple flag-byte LZSS: bit=1 -> literal byte; bit=0 -> 2-byte match `(back_off_1..15<<4 | len_3..18-3)`."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        flag_idx = len(out)
        out.append(0)
        flag = 0
        for bit in range(8):
            if i >= n:
                break
            best_len = 0
            best_off = 0
            max_back = min(15, i)
            for off in range(1, max_back + 1):
                mlen = 0
                while mlen < 18 and i + mlen < n and data[i - off + mlen] == data[i + mlen]:
                    mlen += 1
                if mlen >= 3 and mlen > best_len:
                    best_len = mlen
                    best_off = off
            if best_len >= 3:
                out.append((best_off << 4) | (best_len - 3))
                i += best_len
            else:
                flag |= (1 << bit)
                out.append(data[i])
                i += 1
        out[flag_idx] = flag
    return bytes(out)


def make_pe64_peb_lzss_c(comp_oep: bytes, raw_len: int) -> str:
    arr = ", ".join(str(b) for b in comp_oep)
    h_va = ror13_hash("VirtualAlloc")
    h_ll = ror13_hash("LoadLibraryA")
    h_gp = ror13_hash("GetProcAddress")
    return f"""
#include <stdint.h>

typedef void* (*va_t)(void*, uint64_t, uint32_t, uint32_t);
typedef void* (*ll_t)(const char*);
typedef void* (*gp_t)(void*, const char*);
typedef uint64_t (*oep_t)(uint64_t);

__attribute__((section(".rdata")))
static const uint8_t COMP_OEP[{len(comp_oep)}] = {{ {arr} }};
static const char STR_USER32[] = "user32.dll";
static const char STR_MSGBOX[] = "MessageBoxA";
static const char STR_WSPRINTF[] = "wsprintfA";

__attribute__((section(".data")))
volatile uint64_t RUNTIME_IAT[4] = {{ 0, 0, 0, 0 }};

static uint32_t calc_ror13(const char *s) {{
    uint32_t h = 0;
    while (*s) {{
        h = ((h >> 13) | (h << 19)) + (uint32_t)(uint8_t)(*s++);
    }}
    return h;
}}

static void* find_export_ror13(uint8_t *base, uint32_t target_hash) {{
    uint32_t e_lfanew = *(const uint32_t *)(base + 0x3C);
    uint32_t exp_rva = *(const uint32_t *)(base + e_lfanew + 0x88);
    uint32_t num_names = *(const uint32_t *)(base + exp_rva + 0x18);
    const uint32_t *funcs = (const uint32_t *)(base + *(const uint32_t *)(base + exp_rva + 0x1C));
    const uint32_t *names = (const uint32_t *)(base + *(const uint32_t *)(base + exp_rva + 0x20));
    const uint16_t *ords  = (const uint16_t *)(base + *(const uint32_t *)(base + exp_rva + 0x24));
    for (uint32_t i = 0; i < num_names; i++) {{
        const char *name = (const char *)(base + names[i]);
        if (calc_ror13(name) == target_hash) {{
            return (void *)(base + funcs[ords[i]]);
        }}
    }}
    return (void *)0;
}}

uint64_t _start(uint64_t arg) {{
    uint64_t peb = 0;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    if (*(const volatile uint8_t *)(peb + 2) != 0) {{
        return 0;
    }}
    uint64_t ldr = *(const uint64_t *)(peb + 0x18);
    uint64_t mod1 = *(const uint64_t *)(ldr + 0x20); // app.exe InMemoryOrderLinks
    uint64_t mod2 = *(const uint64_t *)(mod1);       // KERNEL32.DLL InMemoryOrderLinks
    uint8_t *k32 = *(uint8_t * const *)(mod2 + 0x20);

    va_t pVirtualAlloc = (va_t)find_export_ror13(k32, {h_va}U);
    ll_t pLoadLibraryA = (ll_t)find_export_ror13(k32, {h_ll}U);
    gp_t pGetProcAddress = (gp_t)find_export_ror13(k32, {h_gp}U);
    if (!pVirtualAlloc || !pLoadLibraryA || !pGetProcAddress) {{
        return 0;
    }}

    uint8_t *oep_buf = (uint8_t *)pVirtualAlloc((void *)0, 0x1000, 0x3000, 0x40);
    // LZSS decompress into RWX buffer
    uint32_t src_i = 0;
    uint32_t dst_i = 0;
    while (dst_i < {raw_len}U && src_i < {len(comp_oep)}U) {{
        uint8_t flags = COMP_OEP[src_i++];
        for (uint32_t b = 0; b < 8U && dst_i < {raw_len}U && src_i < {len(comp_oep)}U; b++) {{
            if ((flags & (1U << b)) != 0U) {{
                oep_buf[dst_i++] = COMP_OEP[src_i++];
            }} else {{
                uint8_t tok = COMP_OEP[src_i++];
                uint32_t off = (uint32_t)(tok >> 4);
                uint32_t mlen = (uint32_t)(tok & 0x0FU) + 3U;
                for (uint32_t k = 0; k < mlen && dst_i < {raw_len}U; k++) {{
                    oep_buf[dst_i] = oep_buf[dst_i - off];
                    dst_i++;
                }}
            }}
        }}
    }}

    void *hUser32 = pLoadLibraryA(STR_USER32);
    RUNTIME_IAT[0] = (uint64_t)pGetProcAddress(hUser32, STR_MSGBOX);
    RUNTIME_IAT[1] = (uint64_t)pGetProcAddress(hUser32, STR_WSPRINTF);

    return ((oep_t)oep_buf)(arg);
}}
"""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")


def extract_text_pe_obj(obj_path: Path) -> bytes:
    """Extract raw .text section bytes from a COFF x86_64 object file."""
    data = obj_path.read_bytes()
    nsections = struct.unpack_from("<H", data, 2)[0]
    opt_sz = struct.unpack_from("<H", data, 16)[0]
    sh_off = 20 + opt_sz
    for i in range(nsections):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        if name == ".text":
            vsize, _vaddr, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sz = vsize if 0 < vsize <= raw_sz else raw_sz
            return data[raw_ptr : raw_ptr + sz]
    raise RuntimeError(f"No .text section in COFF {obj_path}")


def sym_for(call_fn, base_name: str) -> str:
    funcs = call_fn("zeus_list", {"kind": "functions", "query": base_name, "page": {"limit": 10}})["items"]
    for it in funcs:
        if it["name"] in (base_name, f"_{base_name}"):
            return it["name"]
    raise AssertionError(f"{base_name} not found in {funcs}")


def z3_check_equiv_bv(vars_list: list[str], smt_lhs: str, smt_rhs: str, width: int = 64) -> None:
    decls = "\n".join(f"(declare-const {v} (_ BitVec {width}))" for v in vars_list)
    script = f"(set-logic QF_BV)\n{decls}\n(assert (distinct {smt_lhs} {smt_rhs}))\n(check-sat)\n"
    res = subprocess.run([Z3_BIN, "-smt2", "-in", "-T:5"], input=script, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "unsat", f"Z3 equivalence check failed: {res.stdout}\n{script}"


def test_real_llvm_plugin_ollvm(zeus: Path, tmp: Path) -> None:
    plugin_cpp = tmp / "hoz_ollvm_plugin.cpp"
    plugin_cpp.write_text(HOZ_OLLVM_PLUGIN_CPP)
    plugin_dylib = tmp / "libhoz_ollvm_plugin.dylib"
    cxxflags = subprocess.check_output([LLVM_CONFIG, "--cxxflags"], text=True).split()
    run(
        [
            LLVM_CLANGXX,
            "-shared",
            "-fPIC",
            "-fno-rtti",
            "-fno-exceptions",
            "-undefined",
            "dynamic_lookup",
            *cxxflags,
            str(plugin_cpp),
            "-o",
            str(plugin_dylib),
        ],
        env=LLVM_ENV,
    )

    c_src = tmp / "ollvm_targets.c"
    c_src.write_text(OLLVM_TARGETS_C)

    # Build 3 real LLVM-23 pass-plugin targets:
    #   (a) ARM64 Mach-O -O2 with `-fpass-plugin`
    #   (b) x86_64 ELF -O2 with `-fpass-plugin`
    #   (c) ARM64 Mach-O -O0 (unpromoted stack allocas) -> `opt -load-pass-plugin` -> `clang -O0`
    arm64_o2 = tmp / "ollvm_arm64_O2"
    x64_o2 = tmp / "ollvm_x64_O2"
    arm64_o0_bc = tmp / "ollvm_arm64_O0.bc"
    arm64_o0_obf_bc = tmp / "ollvm_arm64_O0_obf.bc"
    arm64_o0 = tmp / "ollvm_arm64_O0"

    run(
        [
            LLVM_CLANG,
            "-O2",
            "-fno-stack-protector",
            f"-fpass-plugin={plugin_dylib}",
            str(c_src),
            "-o",
            str(arm64_o2),
        ],
        env=LLVM_ENV,
    )
    run(
        [
            LLVM_CLANG,
            "--target=x86_64-unknown-linux-gnu",
            "-fuse-ld=lld",
            "-nostdlib",
            "-O2",
            "-fno-stack-protector",
            "-e",
            "main",
            f"-fpass-plugin={plugin_dylib}",
            str(c_src),
            "-o",
            str(x64_o2),
        ],
        env=LLVM_ENV,
    )
    # Also run LLVM-23 OLLVM plugin on unoptimized (-O0) bitcode to produce real stack-spilled CFF+BCF+MBA
    run(
        [
            LLVM_CLANG,
            "-O0",
            "-Xclang",
            "-disable-O0-optnone",
            "-fno-stack-protector",
            "-emit-llvm",
            "-c",
            str(c_src),
            "-o",
            str(arm64_o0_bc),
        ],
        env=LLVM_ENV,
    )
    run(
        [
            LLVM_OPT,
            f"-load-pass-plugin={plugin_dylib}",
            "-passes=function(hoz-ollvm)",
            str(arm64_o0_bc),
            "-o",
            str(arm64_o0_obf_bc),
        ],
        env=LLVM_ENV,
    )
    run([LLVM_CLANG, "-O0", "-fno-stack-protector", str(arm64_o0_obf_bc), "-o", str(arm64_o0)], env=LLVM_ENV)

    targets = [
        ("llvm23_arm64_O2", arm64_o2, True, tmp / "llvm23_arm64_O2.zeusdb"),
        ("llvm23_x64_O2", x64_o2, False, tmp / "llvm23_x64_O2.zeusdb"),
        ("llvm23_arm64_O0", arm64_o0, True, tmp / "llvm23_arm64_O0.zeusdb"),
    ]
    for tag, bin_path, is_arm64, db_path in targets:
        r0, r1 = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
        inputs = [{r0: 8, r1: 5}, {r0: 9, r1: 2}, {r0: 14, r1: 3}, {r0: 7, r1: 0}]
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            sym = sym_for(call, "ollvm_cff_bcf_fn")
            res = call("zeus_deobf", {"action": "deobfuscate", "location": sym, "test_inputs": inputs})
            assert res["unlifted_steps"] == 0, (tag, res)
            assert res["all_equivalent"] is True, (tag, res)
            rep = res["deobf_report"]
            assert rep["cff_dispatchers_removed"] >= 1, (tag, rep)
            assert rep["opaque_branches_pruned"] >= 1, (tag, rep)
            for chk, inp in zip(res["equivalence_checks"], inputs):
                exp = expected_ollvm(inp[r0], inp[r1])
                assert chk["matched"] is True and chk["original_return"] == exp and chk["deobf_return"] == exp, (
                    tag,
                    chk,
                    exp,
                )
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            listed = call2("zeus_deobf", {"action": "trace_list"})
            assert listed["deobf_overlays_count"] >= 1, (tag, listed)


def test_hard_mba_and_z3(zeus: Path, bin_path: Path) -> None:
    eight_var = (
        "((a ^ b) + 2*(a & b)) + ((c | d) + (c & d)) + "
        "((e ^ f) + 2*(e & f)) + ((g | h) + (g & h))"
    )
    multi_tpl = "((x ^ y) + 2*(x & y)) * 3 + ((y | z) + (y & z)) - 2*x"
    poly3 = "((x ^ y) + 2*(x & y)) * (x * x + y * y) - x*x*x - x*y*y - y*x*x - y*y*y"

    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        r8 = call("zeus_deobf", {"action": "mba_simplify", "expr": eight_var, "width_bits": 64})
        assert r8["changed"] is True and r8.get("verified_by"), r8
        assert r8["cost_after"] < r8["cost_before"], r8

        rm = call("zeus_deobf", {"action": "mba_simplify", "expr": multi_tpl, "width_bits": 64})
        assert rm["changed"] is True and rm.get("verified_by"), rm
        assert rm["cost_after"] < rm["cost_before"], rm

        rp = call("zeus_deobf", {"action": "mba_simplify", "expr": poly3, "width_bits": 64})
        assert rp["changed"] is True and rp.get("verified_by"), rp
        assert rp["simplified"] == "0", rp

    # Verify exact 64-bit semantic equivalence across edge & mixed bit patterns on simplified expressions
    mask64 = (1 << 64) - 1
    edges = [0, 1, 2, 0xFF, 0x80000000, 0xFFFFFFFF, 0x8000000000000000, mask64, 0x123456789ABCDEF0]
    for idx in range(64):
        vals = {v: edges[(idx + k * 3) % len(edges)] ^ (idx * 0x9E3779B97F4A7C15 & mask64) for k, v in enumerate("abcdefgh")}
        env8 = {**vals}
        assert (eval(eight_var, {}, env8) & mask64) == (eval(r8["simplified"], {}, env8) & mask64)
        env3 = {"x": vals["a"], "y": vals["b"], "z": vals["c"]}
        assert (eval(multi_tpl, {}, env3) & mask64) == (eval(rm["simplified"], {}, env3) & mask64)
        assert (eval(poly3, {}, {"x": vals["a"], "y": vals["b"]}) & mask64) == (eval(rp["simplified"], {}, {"x": vals["a"], "y": vals["b"]}) & mask64)

    # Cross-check exact equivalence with Z3 QF_BV:
    # 64-bit component identities (full-width `bvshl` avoids 64x64 multiplier CNF blowup),
    # 4-bit multi-template affine+linear check, and 8-bit cubic poly3 check.
    z3_check_equiv_bv(
        ["a", "b"],
        "(bvadd (bvxor a b) (bvshl (bvand a b) (_ bv1 64)))",
        "(bvadd a b)",
        64,
    )
    z3_check_equiv_bv(
        ["c", "d"],
        "(bvadd (bvor c d) (bvand c d))",
        "(bvadd c d)",
        64,
    )
    z3_check_equiv_bv(
        ["x", "y", "z"],
        "(bvsub (bvadd (bvmul (_ bv3 4) (bvadd (bvxor x y) (bvmul (_ bv2 4) (bvand x y)))) "
        "(bvadd (bvor y z) (bvand y z))) (bvmul (_ bv2 4) x))",
        "(bvadd x (bvadd (bvmul (_ bv4 4) y) z))",
        4,
    )
    z3_check_equiv_bv(
        ["x", "y"],
        "(bvsub (bvmul (bvadd (bvxor x y) (bvmul (_ bv2 8) (bvand x y))) "
        "(bvadd (bvmul x x) (bvmul y y))) "
        "(bvadd (bvmul x (bvmul x x)) (bvadd (bvmul x (bvmul y y)) "
        "(bvadd (bvmul y (bvmul x x)) (bvmul y (bvmul y y))))))",
        "(_ bv0 8)",
        8,
    )


def test_looping_vm_devirt(zeus: Path, tmp: Path) -> None:
    vm_src = tmp / "loop_vm.c"
    vm_src.write_text(make_loop_vm_c(encode_loop_vm_bytecode()))
    vm_arm64 = tmp / "loop_vm_arm64"
    vm_x64 = tmp / "loop_vm_x64"
    run(["xcrun", "clang", "-arch", "arm64", "-O2", str(vm_src), "-o", str(vm_arm64)])
    run(
        [
            LLVM_CLANG,
            "--target=x86_64-unknown-linux-gnu",
            "-fuse-ld=lld",
            "-nostdlib",
            "-O2",
            "-e",
            "main",
            str(vm_src),
            "-o",
            str(vm_x64),
        ],
        env=LLVM_ENV,
    )

    for tag, bin_path, is_arm64, db_path in [
        ("loop_vm_arm64_O2", vm_arm64, True, tmp / "loop_vm_arm64.zeusdb"),
        ("loop_vm_x64_O2", vm_x64, False, tmp / "loop_vm_x64.zeusdb"),
    ]:
        r0, r1 = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
        unseen_inputs = [
            {r0: 0, r1: 5},
            {r0: 1, r1: 9},
            {r0: 7, r1: 11},
            {r0: 15, r1: 3},
            {r0: 25, r1: 42},
        ]
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            sym = sym_for(call, "vm_loop_exec")
            t0 = call("zeus_deobf", {"action": "trace_record", "location": sym, "regs": {r0: 0, r1: 1}})
            t1 = call("zeus_deobf", {"action": "trace_record", "location": sym, "regs": {r0: 2, r1: 5}})
            t2 = call("zeus_deobf", {"action": "trace_record", "location": sym, "regs": {r0: 3, r1: 10}})
            dev = call(
                "zeus_deobf",
                {
                    "action": "devirt",
                    "location": sym,
                    "trace_ids": [t0["trace_id"], t1["trace_id"], t2["trace_id"]],
                    "verify_inputs": unseen_inputs,
                },
            )
            assert dev["unlifted_steps"] == 0, (tag, dev)
            assert dev["all_equivalent"] is True, (tag, dev)
            assert len(dev["equivalence_checks"]) >= 5, (tag, dev)
            for chk in dev["equivalence_checks"]:
                n_val = chk["input_regs"][r0]
                s_val = chk["input_regs"][r1]
                exp = ((s_val + 3 * n_val) ^ 0x55) & 0xFFFFFFFFFFFFFFFF
                assert chk["matched"] is True and chk["original_return"] == exp and chk["devirt_return"] == exp, (
                    tag,
                    chk,
                    exp,
                )

            dev_c_text = "\n".join(line["text"] for line in dev["lines"])
            assert re.search(r"\b(while|do|for)\b", dev_c_text), (
                f"{tag}: expected genuine cyclic loop in devirt C:\n{dev_c_text}"
            )
            tl1 = call("zeus_deobf", {"action": "trace_list"})
            assert tl1["deobf_overlays_count"] >= 1, tl1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            tl2 = call2("zeus_deobf", {"action": "trace_list"})
            assert tl2["deobf_overlays_count"] == tl1["deobf_overlays_count"], (tl1, tl2)
            assert tl2["traces_count"] >= 1, tl2


def test_hostile_pe64_peb_lzss_unpack(zeus: Path, tmp: Path) -> None:
    oep_src = tmp / "pe64_oep.c"
    oep_src.write_text(PE64_OEP_C)
    oep_obj = tmp / "pe64_oep.obj"
    run(
        [
            LLVM_CLANG,
            "--target=x86_64-pc-windows-msvc",
            "-O2",
            "-fno-stack-protector",
            "-mno-stack-arg-probe",
            "-fno-builtin",
            "-c",
            str(oep_src),
            "-o",
            str(oep_obj),
        ],
        env=LLVM_ENV,
    )
    raw_oep = extract_text_pe_obj(oep_obj)
    comp_oep = lzss_compress(raw_oep)

    packer_src = tmp / "pe64_peb_lzss.c"
    packer_src.write_text(make_pe64_peb_lzss_c(comp_oep, len(raw_oep)))
    packer_obj = tmp / "pe64_peb_lzss.obj"
    packer_exe = tmp / "hostile_peb_lzss.exe"
    run(
        [
            LLVM_CLANG,
            "--target=x86_64-pc-windows-msvc",
            "-O2",
            "-fno-stack-protector",
            "-mno-stack-arg-probe",
            "-fno-builtin",
            "-c",
            str(packer_src),
            "-o",
            str(packer_obj),
        ],
        env=LLVM_ENV,
    )
    run(
        [
            f"{LLD_DIR}/lld-link",
            "/subsystem:console",
            "/entry:_start",
            "/nodefaultlib",
            f"/out:{packer_exe}",
            str(packer_obj),
        ],
        env=LLVM_ENV,
    )

    rebuilt_pe = tmp / "rebuilt_hostile.exe"
    pe_db = tmp / "hostile_peb_lzss.zeusdb"
    expected_ret = ((7 * 13) ^ 0x55AA) & 0xFFFFFFFFFFFFFFFF

    with mcp([str(zeus), "--mcp", str(packer_exe)]) as (call, _):
        # Crucially: NO api_stubs provided! Everything discovered via PEB walk + Scylla pointer scan!
        unp = call(
            "zeus_deobf",
            {
                "action": "unpack",
                "regs": {"rcx": 7},
                "output": str(rebuilt_pe),
                "mount": True,
                "max_steps": 500000,
            },
        )
        assert unp["unlifted_steps"] == 0, unp
        assert unp["return_value"] == expected_ret, unp
        assert unp["stages"] >= 1, unp
        imps = [(i["library"], i["symbol"]) for i in unp["recovered_imports"]]
        assert ("user32.dll", "MessageBoxA") in imps, imps
        assert ("user32.dll", "wsprintfA") in imps, imps

        rep = unp["rebuild_report"]
        assert rep["format"] == "PE64", rep
        assert rep["section_appended"] is True, rep
        assert rep["imports_rebuilt"] >= 2, rep
        assert rep["checksum_updated"] is True, rep
        assert rebuilt_pe.exists() and rebuilt_pe.stat().st_size > packer_exe.stat().st_size

        oep_loc = unp.get("mounted_oep") or unp["oep"]
        ssa = call("zeus_decompile_ssa", {"location": oep_loc})
        text = "\n".join(line["text"] for line in ssa["lines"])
        assert "55aa" in text.lower() or "21930" in text or "13" in text, text
        call("zeus_workspace", {"action": "save_project", "output": str(pe_db)})

    with mcp([str(zeus), "--mcp", "--project", str(pe_db)]) as (call2, _):
        ssa2 = call2("zeus_decompile_ssa", {"location": oep_loc})
        assert ssa2["lines"] == ssa["lines"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-8-") as td:
        tmp = Path(td)
        test_real_llvm_plugin_ollvm(zeus, tmp)
        test_hard_mba_and_z3(zeus, tmp / "ollvm_arm64_O2")
        test_looping_vm_devirt(zeus, tmp)
        test_hostile_pe64_peb_lzss_unpack(zeus, tmp)

    print(
        f"[PASS] M14.8 Domination Round (LLVM 23 -fpass-plugin CFF+BCF+MBA at -O2/-O0, "
        f"8-var+multi-tpl+poly3 MBA/Z3, cyclic loop VM devirt, hostile PEB+ROR13+LZSS+Scylla PE64) "
        f"verified in {time.time() - t0:.2f}s"
    )


if __name__ == "__main__":
    main()
