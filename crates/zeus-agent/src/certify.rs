#![forbid(unsafe_code)]
//! True C-execution self-certification (`zeus certify` / `zeus_certify`).
//!
//! Compiles HoZ's actual emitted pseudocode C (`zeus_decompile_ssa`) with the system C
//! compiler (`cc -std=c11 -O1`) and executes it side-by-side against `ZirEmulator`
//! (and an independent `dlopen` native / `qemu-aarch64` machine-code oracle when
//! host-compatible `ET_DYN` ELFs are audited) on deterministic + boundary vectors.

use crate::{CliOutput, Launch, session};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsString,
    fmt::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use zeus_analysis::analysis::{Analysis, Graph};
use zeus_core::{HostComputeProfile, arch::Architecture};
use zeus_decompiler::{DecompileOptions, DecompileStatus, decompile_ssa_with_options};
use zeus_dynamic::emu::{
    EmuStopReason, ZirEmulator, abi_arg_reg_for_layout, lift_analysis_function,
};
use zeus_ir::Op;
use zeus_script::{WasmCertifyOracle, WasmOracleOutcome, WasmOracleValKind};
use zeus_types::{TypeKind, TypeLibrary, compute_layout};

const DEFAULT_VECTOR_COUNT: usize = 20;
const DEFAULT_MAX_STEPS: u64 = 50_000;
const DEFAULT_MAX_FUNCTIONS: usize = 64;
const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MAX_CERTIFY_ARITY: usize = 8;
const ARENA_SLOTS: usize = 32;
const PTR_BUF_LEN: usize = 512;
const ARENA_BYTES: usize = ARENA_SLOTS * PTR_BUF_LEN;
const ARENA_BASE: u64 = 0x2001_0000;
const BUMP_BASE: u64 = 0x3000_0000;
const BUMP_LEN: u64 = 65_536;
const TLS_BASE: u64 = 0x4000_0000;
const TLS_CANARY_32: u32 = 0x5A3C_9600;
const TLS_CANARY_64: u64 = 0x5A3C_96A5_C35A_1200;
const SENTINEL_RET_PC: u64 = 0xDEAD_BEEF_0000_0000;
const NORM_PTR_TAG: u64 = 0xCAFE_0000_0000_0000;
const NORM_HEAP_TAG: u64 = 0xBEEF_0000_0000_0000;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

const C_CAND_PREAMBLE: &str = r#"#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#if defined(__unix__) || defined(__APPLE__)
#include <strings.h>
#endif
#include <math.h>
typedef uintptr_t (*fn_ptr_t)();
#ifdef __SIZEOF_INT128__
typedef unsigned __int128 __hoz_u128_u __attribute__((aligned(1), may_alias));
#define _mm_loadu_si128(p) (*((const __hoz_u128_u *)(const void *)(p)))
#define _mm_storeu_si128(p, v) (*((__hoz_u128_u *)(void *)(p)) = (unsigned __int128)(v))
#endif
static uint8_t __hoz_tls_blk[256] __attribute__((aligned(16))) = {
    [0x14] = 0x00, 0x96, 0x3C, 0x5A,
    [0x28] = 0x00, 0x12, 0x5A, 0xC3, 0xA5, 0x96, 0x3C, 0x5A,
};
static inline uint32_t lzcount(uint32_t x) {
    if (x == 0u) return 32u;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_clz(x);
#else
    uint32_t n = 0u;
    while ((x & 0x80000000u) == 0u) { n++; x <<= 1; }
    return n;
#endif
}
static inline uint32_t tzcount(uint32_t x) {
    if (x == 0u) return 32u;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctz(x);
#else
    uint32_t n = 0u;
    while ((x & 1u) == 0u) { n++; x >>= 1; }
    return n;
#endif
}
static inline uint32_t popcount(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    uint32_t n = 0u;
    while (x != 0u) { n += (uint32_t)(x & 1u); x >>= 1; }
    return n;
#endif
}
"#;

/// Seed logic shared verbatim between compiled-C drivers and the native/QEMU ELF oracle.
const C_VECTOR_SEED_HELPERS: &str = r#"#ifndef HOZ_BUMP_SIZE
#define HOZ_BUMP_SIZE 65536ULL
#endif
static uint64_t hoz_splitmix64(uint64_t *s){uint64_t z=(*s+=0x9e3779b97f4a7c15ULL);z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
static uint64_t hoz_fnv1a_64(const uint8_t *buf,size_t len,uint64_t acc){for(size_t i=0;i<len;i++){acc^=(uint64_t)buf[i];acc*=0x100000001b3ULL;}return acc;}
static void hoz_seed_buf(int k,int slot,int is_str,uint8_t *out){
memset(out,0,512);
if(!is_str){if(k==0)return;for(int i=0;i<32;i++)out[i*8]=(uint8_t)((k*5+slot*3+i)&15);return;}
if(k==0)return;
if(k==1){out[0]=(uint8_t)('a'+(slot%26));out[1]=0;return;}
if(k==2){size_t len=(size_t)(32+slot*4);if(len>=256)len=255;for(size_t i=0;i<len;i++)out[i]=(uint8_t)(0x20+((i+(size_t)(slot*7))%95));out[len]=0;return;}
if(k==3){for(int i=0;i<256;i++)out[i]=(uint8_t)((i+slot*17)&0xff);return;}
if(k==4){uint8_t hi=(slot&1)?0xAAu:0xFFu,lo=(slot&1)?0x55u:0x00u;for(int i=0;i<256;i++)out[i]=(i&1)?lo:hi;return;}
if(k==5){static const int32_t words[8]={0,1,-1,0x7fff,-0x8000,0x7fffffff,(-0x7fffffff-1),0x100};for(int i=0;i<8;i++){int32_t v=words[(i+slot)&7];memcpy(out+i*4,&v,4);}return;}
if(k==6){size_t len=(size_t)(15+slot);if(len>=256)len=255;for(size_t i=0;i<len;i++)out[i]=(uint8_t)('A'+((i+(size_t)slot)%26));out[len]=0;return;}
uint64_t st=0x517cc1b727220a95ULL^((uint64_t)k*0x9e3779b97f4a7c15ULL)^((uint64_t)slot*0xbf58476d1ce4e5b9ULL);
for(int i=0;i<256;i+=8){uint64_t r=hoz_splitmix64(&st);for(int b=0;b<8;b++)out[i+b]=(uint8_t)(r>>(b*8));}
if((k&1)!=0){uint32_t np=(uint32_t)((k*7+slot*5)%64);for(uint32_t j=0;j<np;j++)out[j]=(uint8_t)('0'+(out[j]%75));out[np]=0;}
}
static uint64_t hoz_seed_scalar(int k,int slot,int has_ptrs){
static const uint64_t sv[20]={0,1,2,3,4,7,8,12,16,20,24,32,48,64,15,31,63,5,9,13};
static const uint64_t wv[22]={0ULL,1ULL,2ULL,3ULL,7ULL,15ULL,16ULL,31ULL,32ULL,63ULL,64ULL,127ULL,128ULL,255ULL,0x7fffULL,0xffffULL,0x7fffffffULL,0x80000000ULL,0xffffffffULL,0x7fffffffffffffffULL,0x8000000000000000ULL,0xffffffffffffffffULL};
if(has_ptrs)return(k<20)?sv[(k+slot*3)%20]:(uint64_t)((k*13+slot*5)%64);
if(k<22&&slot==0)return wv[k];
uint64_t st=0x243f6a8885a308d3ULL^((uint64_t)k*0x9e3779b97f4a7c15ULL)^((uint64_t)slot*0x94d049bb133111ebULL);
return hoz_splitmix64(&st);
}
static inline float hoz_bits_to_f32(uint32_t b){float v;memcpy(&v,&b,4);return v;}
static inline uint32_t hoz_f32_to_bits(float v){uint32_t b;memcpy(&b,&v,4);return b;}
static inline double hoz_bits_to_f64(uint64_t b){double v;memcpy(&v,&b,8);return v;}
static inline uint64_t hoz_f64_to_bits(double v){uint64_t b;memcpy(&b,&v,8);return b;}
static uint32_t hoz_canon_f32(uint32_t b){return((b&0x7f800000u)==0x7f800000u&&(b&0x7fffffu))?0x7fc00000u:b;}
static uint64_t hoz_canon_f64(uint64_t b){return((b&0x7ff0000000000000ULL)==0x7ff0000000000000ULL&&(b&0xfffffffffffffULL))?0x7ff8000000000000ULL:b;}
static double hoz_seed_f64_val(int k,int slot){
static const double tbl[16]={0.0,-0.0,1.0,-1.0,0.5,-0.5,2.0,-3.5,42.25,-1024.125,0.000125,-0.000125,10000.5,-10000.5,0.125,3.1415925};
if(k<8)return tbl[(k+slot*3)&15];
uint64_t st=0x6a09e667f3bcc909ULL^((uint64_t)k*0x9e3779b97f4a7c15ULL)^((uint64_t)slot*0xbf58476d1ce4e5b9ULL);
return((double)((int32_t)(hoz_splitmix64(&st)&0xffffULL)-32768))*0.0625;
}
static uint32_t hoz_seed_f32_bits(int k,int slot){return hoz_canon_f32(hoz_f32_to_bits((float)hoz_seed_f64_val(k,slot)));}
static uint64_t hoz_seed_f64_bits(int k,int slot){return hoz_canon_f64(hoz_f64_to_bits(hoz_seed_f64_val(k,slot)));}
static uint64_t hoz_stack_anchor=0,hoz_brk_anchor=0,hoz_libc_base=0,hoz_libc_end=0,hoz_self_cand_addr=0,hoz_self_target_addr=0;
struct hoz_dso_range { uint64_t lo, hi, tag; };
static struct hoz_dso_range hoz_dsos[64];
static int hoz_ndsos = 0;
static uint64_t hoz_norm_ptr_ex(uint64_t val,uint64_t ab,uint64_t bb,uint64_t sb,uint64_t se){
if(hoz_self_cand_addr!=0&&val==hoz_self_cand_addr)val=hoz_self_target_addr;
if(val>=ab&&val<ab+32ULL*512ULL)return 0xCAFE000000000000ULL|(val-ab);
if(bb!=0&&val>=bb&&val<bb+HOZ_BUMP_SIZE)return 0xBEEF000000000000ULL|(val-bb);
if(sb!=0&&se>sb&&val>=sb&&val<se)return 0x1DA7000000000000ULL|(val-sb);
if(hoz_libc_base!=0&&hoz_libc_end>hoz_libc_base&&val>=hoz_libc_base&&val<hoz_libc_end)return 0x11BC000000000000ULL|(val-hoz_libc_base);
for(int di=0;di<hoz_ndsos;di++){if(val>=hoz_dsos[di].lo&&val<hoz_dsos[di].hi)return 0x11B0000000000000ULL|hoz_dsos[di].tag|((val-hoz_dsos[di].lo)&0xFFFFFFFFULL);}
if(hoz_brk_anchor>0x40000ULL&&val>=hoz_brk_anchor-0x40000ULL&&val<hoz_brk_anchor+0x1000000ULL)return 0xB8E0000000000000ULL|(val-(hoz_brk_anchor-0x40000ULL));
if(hoz_stack_anchor>0x40000ULL&&val>=hoz_stack_anchor-0x40000ULL&&val<=hoz_stack_anchor+0x40000ULL)return 0x57AC000000000000ULL;
if(hoz_stack_anchor==0&&ab>0x20000ULL&&val>=ab-0x20000ULL&&val<ab)return 0x57AC000000000000ULL;
return val;
}
static uint64_t hoz_norm_ptr(uint64_t val,uint64_t ab,uint64_t bb){
return hoz_norm_ptr_ex(val,ab,bb,0,0);
}
static uint64_t hoz_hash_arena_ex(const uint8_t arena[32][512],uint32_t active,uint64_t ab,uint64_t bb,uint64_t sb,uint64_t se,uint64_t acc){
for(int s=0;s<32;s++){if(!((active>>s)&1u))continue;for(int o=0;o<512;o+=8){uint64_t w=0;memcpy(&w,&arena[s][o],8);w=hoz_norm_ptr_ex(w,ab,bb,sb,se);acc=hoz_fnv1a_64((const uint8_t *)&w,8,acc);}}
return acc;
}
static uint64_t hoz_hash_arena(const uint8_t arena[32][512],uint32_t active,uint64_t ab,uint64_t bb,uint64_t acc){
return hoz_hash_arena_ex(arena,active,ab,bb,0,0,acc);
}
static void hoz_apply_edges(uint8_t arena[32][512],const char *p){
if(!p||!*p)return;
while(*p){char *e1=NULL,*e2=NULL,*e3=NULL;unsigned long ps=strtoul(p,&e1,10);if(!e1||*e1!=':')break;unsigned long off=strtoul(e1+1,&e2,10);if(!e2||*e2!=':')break;unsigned long cs=strtoul(e2+1,&e3,10);if(ps<32&&cs==33){memset(arena[ps],0,512);}else if(ps<32&&cs<=32&&off+8<=512){uint64_t ptr=(cs==32)?0ULL:(uint64_t)(uintptr_t)&arena[cs][0];memcpy(&arena[ps][off],&ptr,8);}p=(e3&&*e3==',')?e3+1:"";}
}
static void hoz_prep_vec(int k,uint8_t arena[32][512],uint32_t active,uint32_t str_m,const char *edges,uint32_t ptr_m,uint32_t fn_m,uint32_t f32_m,uint32_t f64_m,uint32_t null_m,uint32_t nz_m,const char *precond,uint64_t args[8]){
for(int s=0;s<32;s++)if((active>>s)&1u)hoz_seed_buf(k,s,(int)((str_m>>s)&1u),arena[s]);
hoz_apply_edges(arena,edges);
int hp=(ptr_m!=0)?1:0;
for(int p=0;p<8;p++){if((ptr_m>>p)&1u)args[p]=(k==0&&((null_m>>p)&1u))?0:(uint64_t)(uintptr_t)&arena[p][0];else if((fn_m>>p)&1u)args[p]=0;else if((f32_m>>p)&1u)args[p]=(uint64_t)hoz_seed_f32_bits(k,p);else if((f64_m>>p)&1u)args[p]=hoz_seed_f64_bits(k,p);else{uint64_t sv=hoz_seed_scalar(k,p,hp);if(((nz_m>>p)&1u)&&sv==0)sv=1;args[p]=sv;}}
if(precond&&*precond){const char *q=precond;while(*q){if(q[0]=='s'&&q[1]==':'){char *e1=NULL,*e2=NULL;unsigned long p=strtoul(q+2,&e1,10);if(!e1||*e1!='=')break;unsigned long long val=strtoull(e1+1,&e2,10);if(p<8&&!((ptr_m>>p)&1u)&&!((fn_m>>p)&1u)&&!((f32_m>>p)&1u)&&!((f64_m>>p)&1u))args[p]=(uint64_t)val;q=(e2&&*e2==',')?e2+1:"";}else if(q[0]=='f'&&q[1]==':'){char *e1=NULL,*e2=NULL,*e3=NULL;unsigned long ps=strtoul(q+2,&e1,10);if(!e1||*e1!=':')break;unsigned long off=strtoul(e1+1,&e2,10);if(!e2||*e2!='=')break;long val=strtol(e2+1,&e3,10);if(ps<32&&off+4<=512){int32_t cur=0;memcpy(&cur,&arena[ps][off],4);if(cur<=0){int32_t nv=(int32_t)val;memcpy(&arena[ps][off],&nv,4);}}q=(e3&&*e3==',')?e3+1:"";}else break;}}
}
#ifdef __linux__
#define HOZ_FORK_RUN(call) do{pid_t pid=fork();if(pid<0)return 4;if(pid==0)_exit(call);int st=0;if(waitpid(pid,&st,0)<0)return 4;return WIFEXITED(st)?WEXITSTATUS(st):5;}while(0)
#else
#define HOZ_FORK_RUN(call) return(call)
#endif
"#;

const SANDBOX_HELPERS_C: &str = r#"#ifdef __linux__
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#if defined(__x86_64__)
#define HOZ_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define HOZ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif
#define HOZ_ALLOW_SYSCALL(nr) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(nr),0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
#ifdef __NR_fstat
#define HOZ_FSTAT_RULES HOZ_ALLOW_SYSCALL(__NR_fstat),
#else
#define HOZ_FSTAT_RULES
#endif
#ifdef __NR_newfstatat
#define HOZ_NEWFSTATAT_RULES HOZ_ALLOW_SYSCALL(__NR_newfstatat),
#else
#define HOZ_NEWFSTATAT_RULES
#endif
#ifdef __NR_statx
#define HOZ_STATX_RULES HOZ_ALLOW_SYSCALL(__NR_statx),
#else
#define HOZ_STATX_RULES
#endif
#ifdef __NR_alarm
#define HOZ_ALARM_RULES HOZ_ALLOW_SYSCALL(__NR_alarm),
#else
#define HOZ_ALARM_RULES
#endif
#ifdef __NR_getrandom
#define HOZ_GETRANDOM_RULES HOZ_ALLOW_SYSCALL(__NR_getrandom),
#else
#define HOZ_GETRANDOM_RULES
#endif
#ifdef __NR_clock_gettime
#define HOZ_CLOCK_GETTIME_RULES HOZ_ALLOW_SYSCALL(__NR_clock_gettime),
#else
#define HOZ_CLOCK_GETTIME_RULES
#endif
#ifdef __NR_getpid
#define HOZ_GETPID_RULES HOZ_ALLOW_SYSCALL(__NR_getpid),
#else
#define HOZ_GETPID_RULES
#endif
#ifdef __NR_gettid
#define HOZ_GETTID_RULES HOZ_ALLOW_SYSCALL(__NR_gettid),
#else
#define HOZ_GETTID_RULES
#endif
#ifdef __NR_sched_yield
#define HOZ_SCHED_YIELD_RULES HOZ_ALLOW_SYSCALL(__NR_sched_yield),
#else
#define HOZ_SCHED_YIELD_RULES
#endif
#ifdef __NR_madvise
#define HOZ_MADVISE_RULES BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_madvise,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|(EPERM&SECCOMP_RET_DATA)),
#else
#define HOZ_MADVISE_RULES
#endif
#define HOZ_BPF_HEAD(deny) \
BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,arch)),\
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,HOZ_AUDIT_ARCH,1,0),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL),\
BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,nr)),\
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_write,0,7),\
BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,args[0])+4),\
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,4),\
BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,args[0])),\
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,1,1,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,2,0,1),\
BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),BPF_STMT(BPF_RET|BPF_K,(deny))
#define HOZ_BPF_COMMON \
HOZ_ALLOW_SYSCALL(__NR_brk),HOZ_ALLOW_SYSCALL(__NR_mmap),HOZ_ALLOW_SYSCALL(__NR_munmap),\
HOZ_ALLOW_SYSCALL(__NR_futex),\
HOZ_FSTAT_RULES HOZ_NEWFSTATAT_RULES HOZ_STATX_RULES \
HOZ_GETRANDOM_RULES HOZ_CLOCK_GETTIME_RULES HOZ_GETPID_RULES HOZ_GETTID_RULES HOZ_SCHED_YIELD_RULES HOZ_MADVISE_RULES \
HOZ_ALLOW_SYSCALL(__NR_rt_sigaction),HOZ_ALLOW_SYSCALL(__NR_rt_sigprocmask),HOZ_ALLOW_SYSCALL(__NR_rt_sigreturn),\
HOZ_ALARM_RULES HOZ_ALLOW_SYSCALL(__NR_setitimer),HOZ_ALLOW_SYSCALL(__NR_exit),HOZ_ALLOW_SYSCALL(__NR_exit_group)
static int hoz_apply_rlimits(rlim_t mb){struct rlimit ra={mb,mb},rc={5,5},rf={1048576,1048576},rn={32,32},rco={0,0};setrlimit(RLIMIT_CORE,&rco);if(setrlimit(RLIMIT_AS,&ra)||setrlimit(RLIMIT_CPU,&rc)||setrlimit(RLIMIT_FSIZE,&rf)||setrlimit(RLIMIT_NOFILE,&rn)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return -1;return 0;}
static int hoz_install_bpf(struct sock_filter *f,unsigned short n,int ae){
#ifdef HOZ_AUDIT_ARCH
struct sock_fprog p={n,f};if(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&p)!=0){if(ae&&(errno==ENOSYS||errno==EINVAL))return 0;return -1;}
#else
(void)f;(void)n;(void)ae;
#endif
return 0;
}
static int hoz_install_compute_seccomp(int ae){
#ifdef HOZ_AUDIT_ARCH
struct sock_filter f[]={HOZ_BPF_HEAD(SECCOMP_RET_TRAP),HOZ_BPF_COMMON,BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP)};
return hoz_install_bpf(f,(unsigned short)(sizeof(f)/sizeof(f[0])),ae);
#else
(void)ae;return 0;
#endif
}
static int hoz_install_dlopen_seccomp(int ae){
#ifdef HOZ_AUDIT_ARCH
struct sock_filter f[]={HOZ_BPF_HEAD(SECCOMP_RET_TRAP),
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_openat,0,5),BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,args[2])),BPF_STMT(BPF_ALU|BPF_AND|BPF_K,(O_ACCMODE|O_CREAT|O_TRUNC|O_APPEND)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,O_RDONLY,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
#ifdef __NR_open
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_open,0,5),BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,args[1])),BPF_STMT(BPF_ALU|BPF_AND|BPF_K,(O_ACCMODE|O_CREAT|O_TRUNC|O_APPEND)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,O_RDONLY,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
#endif
BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_prctl,0,4),BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,args[0])),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_SECCOMP,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
HOZ_ALLOW_SYSCALL(__NR_read),HOZ_ALLOW_SYSCALL(__NR_pread64),HOZ_ALLOW_SYSCALL(__NR_close),HOZ_ALLOW_SYSCALL(__NR_lseek),HOZ_ALLOW_SYSCALL(__NR_mprotect),HOZ_ALLOW_SYSCALL(__NR_getrandom),
#ifdef __NR_rseq
HOZ_ALLOW_SYSCALL(__NR_rseq),
#endif
#ifdef __NR_arch_prctl
HOZ_ALLOW_SYSCALL(__NR_arch_prctl),
#endif
#ifdef __NR_access
HOZ_ALLOW_SYSCALL(__NR_access),
#endif
#ifdef __NR_faccessat
HOZ_ALLOW_SYSCALL(__NR_faccessat),
#endif
#ifdef __NR_faccessat2
HOZ_ALLOW_SYSCALL(__NR_faccessat2),
#endif
HOZ_ALLOW_SYSCALL(__NR_readlinkat),
#ifdef __NR_statfs
HOZ_ALLOW_SYSCALL(__NR_statfs),
#endif
#ifdef __NR_fstatfs
HOZ_ALLOW_SYSCALL(__NR_fstatfs),
#endif
HOZ_BPF_COMMON,BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP)};
return hoz_install_bpf(f,(unsigned short)(sizeof(f)/sizeof(f[0])),ae);
#else
(void)ae;return 0;
#endif
}
#endif
static sigjmp_buf hoz_jmp;
static volatile sig_atomic_t hoz_jmp_armed = 0;
static void hoz_sig_handler(int s){if(!hoz_jmp_armed){signal(s,SIG_DFL);sigset_t m;sigemptyset(&m);sigaddset(&m,s);sigprocmask(SIG_UNBLOCK,&m,NULL);raise(s);_exit(128+(s&127));}hoz_jmp_armed=0;siglongjmp(hoz_jmp,1);}
static void hoz_install_trap_signals(void){
struct sigaction sa;memset(&sa,0,sizeof(sa));sa.sa_handler=hoz_sig_handler;sigemptyset(&sa.sa_mask);
sigaction(SIGSEGV,&sa,NULL);sigaction(SIGFPE,&sa,NULL);sigaction(SIGBUS,&sa,NULL);sigaction(SIGALRM,&sa,NULL);sigaction(SIGILL,&sa,NULL);sigaction(SIGABRT,&sa,NULL);sigaction(SIGTRAP,&sa,NULL);
#ifdef SIGSYS
sigaction(SIGSYS,&sa,NULL);
#endif
}
"#;

const C_NATIVE_LIBC_INTERPOSE: &str = r#"#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <pwd.h>
static uint8_t hoz_bump[1048576] __attribute__((aligned(16)));
static size_t hoz_bump_cur = 0;
static size_t hoz_bump_vec_start = 0;
static volatile int hoz_interpose_active = 0;
static uint8_t hoz_boot_buf[32768] __attribute__((aligned(16)));
static size_t hoz_boot_cur = 0;
static int hoz_init_busy = 0;
static void *(*hoz_real_malloc)(size_t) = NULL;
static void *(*hoz_real_calloc)(size_t, size_t) = NULL;
static void *(*hoz_real_realloc)(void *, size_t) = NULL;
static void (*hoz_real_free)(void *) = NULL;
static int (*hoz_real_dup)(int) = NULL;
static int (*hoz_real_close)(int) = NULL;
static off_t (*hoz_real_lseek)(int, off_t, int) = NULL;
static int (*hoz_real_ftruncate)(int, off_t) = NULL;
static struct passwd *(*hoz_real_getpwnam)(const char *) = NULL;
static struct group *(*hoz_real_getgrnam)(const char *) = NULL;
static struct servent *(*hoz_real_getservbyname)(const char *, const char *) = NULL;
struct hoz_blk_hdr { size_t size; uint64_t magic; };
#define HOZ_BLK_MAGIC 0x484f5a42554d5031ULL
static void hoz_interpose_init(void) {
    if (hoz_real_malloc || hoz_init_busy) return;
    hoz_init_busy = 1;
    hoz_real_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
    hoz_real_calloc = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "calloc");
    hoz_real_realloc = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
    hoz_real_free = (void (*)(void *))dlsym(RTLD_NEXT, "free");
    hoz_real_dup = (int (*)(int))dlsym(RTLD_NEXT, "dup");
    hoz_real_close = (int (*)(int))dlsym(RTLD_NEXT, "close");
    hoz_real_lseek = (off_t (*)(int, off_t, int))dlsym(RTLD_NEXT, "lseek");
    hoz_real_ftruncate = (int (*)(int, off_t))dlsym(RTLD_NEXT, "ftruncate");
    hoz_real_getpwnam = (struct passwd *(*)(const char *))dlsym(RTLD_NEXT, "getpwnam");
    hoz_real_getgrnam = (struct group *(*)(const char *))dlsym(RTLD_NEXT, "getgrnam");
    hoz_real_getservbyname = (struct servent *(*)(const char *, const char *))dlsym(RTLD_NEXT, "getservbyname");
    hoz_init_busy = 0;
}
static int hoz_in_buf(const void *p, const uint8_t *buf, size_t len) {
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)buf;
    return a >= b && a < b + len;
}
static void *hoz_bump_alloc(size_t n) {
    size_t req = (n < 16 ? 16 : n);
    size_t aligned = (req + 15) & ~(size_t)15;
    size_t total = sizeof(struct hoz_blk_hdr) + aligned;
    if (total < aligned || hoz_bump_cur + total > sizeof(hoz_bump)) return NULL;
    struct hoz_blk_hdr *h = (struct hoz_blk_hdr *)&hoz_bump[hoz_bump_cur];
    hoz_bump_cur += total;
    h->size = req;
    h->magic = HOZ_BLK_MAGIC;
    return (void *)(h + 1);
}
static void *hoz_boot_alloc(size_t n) {
    size_t aligned = (n + 15) & ~(size_t)15;
    if (hoz_boot_cur + aligned > sizeof(hoz_boot_buf)) return NULL;
    void *p = &hoz_boot_buf[hoz_boot_cur];
    hoz_boot_cur += aligned;
    return p;
}
void *malloc(size_t n) {
    if (hoz_interpose_active) return hoz_bump_alloc(n);
    if (!hoz_real_malloc) {
        if (hoz_init_busy) return hoz_boot_alloc(n);
        hoz_interpose_init();
        if (!hoz_real_malloc) return hoz_boot_alloc(n);
    }
    return hoz_real_malloc(n);
}
void *calloc(size_t nmemb, size_t sz) {
    if (nmemb != 0 && sz > ((size_t)-1) / nmemb) return NULL;
    size_t total = nmemb * sz;
    if (hoz_interpose_active) {
        void *p = hoz_bump_alloc(total);
        if (p) { volatile uint8_t *d = (volatile uint8_t *)p; for (size_t i = 0; i < total; i++) d[i] = 0; }
        return p;
    }
    if (!hoz_real_calloc) {
        if (hoz_init_busy) {
            void *p = hoz_boot_alloc(total);
            if (p) { volatile uint8_t *d = (volatile uint8_t *)p; for (size_t i = 0; i < total; i++) d[i] = 0; }
            return p;
        }
        hoz_interpose_init();
        if (!hoz_real_calloc) return hoz_boot_alloc(total);
    }
    return hoz_real_calloc(nmemb, sz);
}
void *realloc(void *ptr, size_t n) {
    if (hoz_interpose_active) {
        if (!ptr) return hoz_bump_alloc(n);
        void *np = hoz_bump_alloc(n);
        if (!np) return NULL;
        size_t copy = n;
        if (hoz_in_buf(ptr, hoz_bump, sizeof(hoz_bump))) {
            const struct hoz_blk_hdr *h = ((const struct hoz_blk_hdr *)ptr) - 1;
            if (h->magic == HOZ_BLK_MAGIC && h->size < copy) copy = h->size;
        }
        volatile uint8_t *d = (volatile uint8_t *)np;
        const volatile uint8_t *s = (const volatile uint8_t *)ptr;
        for (size_t i = 0; i < copy; i++) d[i] = s[i];
        return np;
    }
    if (hoz_in_buf(ptr, hoz_bump, sizeof(hoz_bump)) || hoz_in_buf(ptr, hoz_boot_buf, sizeof(hoz_boot_buf))) {
        return hoz_boot_alloc(n);
    }
    if (!hoz_real_realloc) hoz_interpose_init();
    return hoz_real_realloc ? hoz_real_realloc(ptr, n) : hoz_boot_alloc(n);
}
void free(void *ptr) {
    if (!ptr) return;
    if (hoz_interpose_active) return;
    if (hoz_in_buf(ptr, hoz_bump, sizeof(hoz_bump)) || hoz_in_buf(ptr, hoz_boot_buf, sizeof(hoz_boot_buf))) return;
    if (!hoz_real_free) hoz_interpose_init();
    if (hoz_real_free) hoz_real_free(ptr);
}
int dup(int oldfd) {
    if (hoz_interpose_active) { errno = EBADF; return -1; }
    if (!hoz_real_dup) hoz_interpose_init();
    return hoz_real_dup ? hoz_real_dup(oldfd) : -1;
}
int close(int fd) {
    if (hoz_interpose_active) { errno = EBADF; return -1; }
    if (!hoz_real_close) hoz_interpose_init();
    return hoz_real_close ? hoz_real_close(fd) : -1;
}
off_t lseek(int fd, off_t offset, int whence) {
    if (hoz_interpose_active) { errno = EBADF; return (off_t)-1; }
    if (!hoz_real_lseek) hoz_interpose_init();
    return hoz_real_lseek ? hoz_real_lseek(fd, offset, whence) : (off_t)-1;
}
int ftruncate(int fd, off_t length) {
    if (hoz_interpose_active) { errno = EBADF; return -1; }
    if (!hoz_real_ftruncate) hoz_interpose_init();
    return hoz_real_ftruncate ? hoz_real_ftruncate(fd, length) : -1;
}
struct passwd *getpwnam(const char *name) {
    if (hoz_interpose_active) { errno = ENOENT; return NULL; }
    if (!hoz_real_getpwnam) hoz_interpose_init();
    return hoz_real_getpwnam ? hoz_real_getpwnam(name) : NULL;
}
struct group *getgrnam(const char *name) {
    if (hoz_interpose_active) { errno = ENOENT; return NULL; }
    if (!hoz_real_getgrnam) hoz_interpose_init();
    return hoz_real_getgrnam ? hoz_real_getgrnam(name) : NULL;
}
struct servent *getservbyname(const char *name, const char *proto) {
    if (hoz_interpose_active) { errno = ENOENT; return NULL; }
    if (!hoz_real_getservbyname) hoz_interpose_init();
    return hoz_real_getservbyname ? hoz_real_getservbyname(name, proto) : NULL;
}
size_t strlen(const char *s) {
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}
size_t strnlen(const char *s, size_t maxlen) {
    size_t i = 0;
    while (i < maxlen && s[i]) i++;
    return i;
}
int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == 0) return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    return 0;
}
#undef strchr
char *strchr(const char *s, int c) {
    char ch = (char)c;
    for (;;) {
        if (*s == ch) return (char *)s;
        if (*s == 0) return NULL;
        s++;
    }
}
void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    for (size_t i = 0; i < n; i++) d[i] = b;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    if (d == s || n == 0) return dst;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (p[i] != q[i]) return (int)p[i] - (int)q[i];
    }
    return 0;
}
"#;

const C_DL_PHDR_HELPER: &str = r#"struct hoz_phdr_ctx{const char *target;uint64_t base;uint64_t map_start;uint64_t end;int found;};
static int hoz_libc_phdr_cb(struct dl_phdr_info *info,size_t sz,void *data){(void)sz;(void)data;if(!info->dlpi_name||!strstr(info->dlpi_name,"libc.so"))return 0;uint64_t base=(uint64_t)info->dlpi_addr,lo=UINT64_MAX,hi=0;for(int i=0;i<info->dlpi_phnum;i++){if(info->dlpi_phdr[i].p_type==PT_LOAD){uint64_t s=base+info->dlpi_phdr[i].p_vaddr,e=s+info->dlpi_phdr[i].p_memsz;if(s<lo)lo=s;if(e>hi)hi=e;}}if(hi>lo){hoz_libc_base=lo;hoz_libc_end=hi;return 1;}return 0;}
static const char *hoz_skip_dso_base=NULL;
static int hoz_dso_phdr_cb(struct dl_phdr_info *info,size_t sz,void *data){(void)sz;(void)data;if(hoz_ndsos>=64||!info->dlpi_name||!*info->dlpi_name)return 0;if(strstr(info->dlpi_name,"libc.so")||strstr(info->dlpi_name,"vdso"))return 0;const char *bn=strrchr(info->dlpi_name,'/');bn=bn?bn+1:info->dlpi_name;if(hoz_skip_dso_base&&strcmp(bn,hoz_skip_dso_base)==0)return 0;uint64_t base=(uint64_t)info->dlpi_addr,lo=UINT64_MAX,hi=0;for(int i=0;i<info->dlpi_phnum;i++){if(info->dlpi_phdr[i].p_type==PT_LOAD){uint64_t s=base+info->dlpi_phdr[i].p_vaddr,e=s+info->dlpi_phdr[i].p_memsz;if(s<lo)lo=s;if(e>hi)hi=e;}}if(hi>lo){uint64_t h=hoz_fnv1a_64((const uint8_t *)bn,strlen(bn),0xcbf29ce484222325ULL);hoz_dsos[hoz_ndsos].lo=lo;hoz_dsos[hoz_ndsos].hi=hi;hoz_dsos[hoz_ndsos].tag=(h&0xFFFFULL)<<32;hoz_ndsos++;}return 0;}
static void hoz_refresh_dso_anchors(const char *skip_target){hoz_ndsos=0;const char *bn=skip_target?strrchr(skip_target,'/'):NULL;hoz_skip_dso_base=skip_target?(bn?bn+1:skip_target):NULL;dl_iterate_phdr(hoz_dso_phdr_cb,NULL);}
#ifdef __linux__
static void hoz_init_runtime_anchors(void){hoz_brk_anchor=(uint64_t)(uintptr_t)sbrk(0);dl_iterate_phdr(hoz_libc_phdr_cb,NULL);}
#else
static void hoz_init_runtime_anchors(void){}
#endif
static int hoz_phdr_cb(struct dl_phdr_info *info,size_t sz,void *data){(void)sz;struct hoz_phdr_ctx *c=(struct hoz_phdr_ctx *)data;if(!info->dlpi_name||!*info->dlpi_name)return 0;const char *b1=strrchr(info->dlpi_name,'/'),*b2=strrchr(c->target,'/');b1=b1?b1+1:info->dlpi_name;b2=b2?b2+1:c->target;if(strcmp(info->dlpi_name,c->target)==0||strcmp(b1,b2)==0){c->base=(uint64_t)info->dlpi_addr;c->map_start=c->base;uint64_t mx=0;for(int i=0;i<info->dlpi_phnum;i++){if(info->dlpi_phdr[i].p_type==PT_LOAD){uint64_t e=info->dlpi_phdr[i].p_vaddr+info->dlpi_phdr[i].p_memsz;if(e>mx)mx=e;}}c->end=c->base+mx;c->found=1;return 1;}return 0;}
#ifdef __linux__
static const char *hoz_load_static_elf(const char *path,struct hoz_phdr_ctx *ctx){
#if UINTPTR_MAX == UINT64_MAX
typedef Elf64_Ehdr hoz_ehdr_t;typedef Elf64_Phdr hoz_phdr_t;typedef Elf64_Dyn hoz_dyn_t;typedef Elf64_Rel hoz_rel_t;typedef Elf64_Rela hoz_rela_t;const unsigned char want_cls=ELFCLASS64;
#define HOZ_R_TYPE(i) ELF64_R_TYPE(i)
#else
typedef Elf32_Ehdr hoz_ehdr_t;typedef Elf32_Phdr hoz_phdr_t;typedef Elf32_Dyn hoz_dyn_t;typedef Elf32_Rel hoz_rel_t;typedef Elf32_Rela hoz_rela_t;const unsigned char want_cls=ELFCLASS32;
#define HOZ_R_TYPE(i) ELF32_R_TYPE(i)
#endif
int fd=open(path,O_RDONLY);if(fd<0)return "open_failed";
hoz_ehdr_t eh;if(pread(fd,&eh,sizeof(eh),0)!=(ssize_t)sizeof(eh)){close(fd);return "bad_ehdr";}
if(memcmp(eh.e_ident,ELFMAG,SELFMAG)!=0||eh.e_ident[EI_CLASS]!=want_cls||(eh.e_type!=ET_EXEC&&eh.e_type!=ET_DYN)){close(fd);return "unsupported_elf";}
if(eh.e_phnum==0||eh.e_phnum>64||eh.e_phentsize!=sizeof(hoz_phdr_t)){close(fd);return "bad_phdrs";}
hoz_phdr_t ph[64];
if(pread(fd,ph,(size_t)eh.e_phnum*sizeof(hoz_phdr_t),(off_t)eh.e_phoff)!=(ssize_t)((size_t)eh.e_phnum*sizeof(hoz_phdr_t))){close(fd);return "phdr_read_failed";}
long pgszl=sysconf(_SC_PAGESIZE);uint64_t pgsz=(pgszl>0)?(uint64_t)pgszl:4096ULL;
uint64_t min_va=UINT64_MAX,max_va=0;uint64_t pts[128];int npts=0;
for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=PT_LOAD||ph[i].p_memsz==0)continue;uint64_t ps=(uint64_t)ph[i].p_vaddr&~(pgsz-1ULL);uint64_t pe=((uint64_t)ph[i].p_vaddr+(uint64_t)ph[i].p_memsz+pgsz-1ULL)&~(pgsz-1ULL);if(ps<min_va)min_va=ps;if(pe>max_va)max_va=pe;if(npts+2<=128){pts[npts++]=ps;pts[npts++]=pe;}}
if(min_va>=max_va||(max_va-min_va)>(128ULL*1024ULL*1024ULL)){close(fd);return "span_invalid";}
uint64_t span=max_va-min_va;uint64_t load_bias=0;void *m=MAP_FAILED;
if(eh.e_type==ET_EXEC){
#ifdef MAP_FIXED_NOREPLACE
m=mmap((void *)(uintptr_t)min_va,(size_t)span,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
#endif
if(m==MAP_FAILED||(uintptr_t)m!=(uintptr_t)min_va){close(fd);return "mmap_collision";}
}else{
m=mmap(NULL,(size_t)span,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
if(m==MAP_FAILED){close(fd);return "mmap_failed";}
load_bias=(uint64_t)(uintptr_t)m-min_va;
}
for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=PT_LOAD||ph[i].p_filesz==0)continue;size_t done=0;while(done<(size_t)ph[i].p_filesz){ssize_t n=pread(fd,(uint8_t *)(uintptr_t)(load_bias+(uint64_t)ph[i].p_vaddr+(uint64_t)done),(size_t)ph[i].p_filesz-done,(off_t)((uint64_t)ph[i].p_offset+(uint64_t)done));if(n<=0){close(fd);return "seg_read_failed";}done+=(size_t)n;}}
close(fd);
if(eh.e_type==ET_DYN&&load_bias!=0){
uint64_t dyn_va=0,dyn_sz=0;
for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type==PT_DYNAMIC){dyn_va=(uint64_t)ph[i].p_vaddr;dyn_sz=(uint64_t)ph[i].p_memsz;break;}}
if(dyn_va>=min_va&&dyn_va+dyn_sz<=max_va&&dyn_sz>=sizeof(hoz_dyn_t)){
const hoz_dyn_t *dyn=(const hoz_dyn_t *)(uintptr_t)(load_bias+dyn_va);
size_t ndyn=(size_t)(dyn_sz/sizeof(hoz_dyn_t));
uint64_t rel_va=0,rel_sz=0,rel_ent=sizeof(hoz_rel_t),rela_va=0,rela_sz=0,rela_ent=sizeof(hoz_rela_t);
for(size_t i=0;i<ndyn;i++){if(dyn[i].d_tag==DT_NULL)break;switch(dyn[i].d_tag){case DT_REL:rel_va=(uint64_t)dyn[i].d_un.d_ptr;break;case DT_RELSZ:rel_sz=(uint64_t)dyn[i].d_un.d_val;break;case DT_RELENT:if(dyn[i].d_un.d_val)rel_ent=(uint64_t)dyn[i].d_un.d_val;break;case DT_RELA:rela_va=(uint64_t)dyn[i].d_un.d_ptr;break;case DT_RELASZ:rela_sz=(uint64_t)dyn[i].d_un.d_val;break;case DT_RELAENT:if(dyn[i].d_un.d_val)rela_ent=(uint64_t)dyn[i].d_un.d_val;break;}}
if(rel_sz>0&&rel_ent>=sizeof(hoz_rel_t)&&rel_va>=min_va&&rel_va+rel_sz<=max_va){
for(uint64_t off=0;off+sizeof(hoz_rel_t)<=rel_sz;off+=rel_ent){const hoz_rel_t *r=(const hoz_rel_t *)(uintptr_t)(load_bias+rel_va+off);unsigned int rt=(unsigned int)HOZ_R_TYPE(r->r_info);int is_rel=0;
#if defined(__arm__)
is_rel=(rt==23u);
#elif defined(__i386__)
is_rel=(rt==8u);
#elif defined(__mips__)
is_rel=(rt==3u);
#elif defined(__x86_64__)
is_rel=(rt==8u);
#elif defined(__aarch64__)
is_rel=(rt==1027u);
#elif defined(__riscv)
is_rel=(rt==3u);
#endif
uint64_t tgt=(uint64_t)r->r_offset;
if(is_rel&&tgt>=min_va&&tgt+sizeof(uintptr_t)<=max_va){uintptr_t *slot=(uintptr_t *)(uintptr_t)(load_bias+tgt);*slot+=(uintptr_t)load_bias;}
}}
if(rela_sz>0&&rela_ent>=sizeof(hoz_rela_t)&&rela_va>=min_va&&rela_va+rela_sz<=max_va){
for(uint64_t off=0;off+sizeof(hoz_rela_t)<=rela_sz;off+=rela_ent){const hoz_rela_t *r=(const hoz_rela_t *)(uintptr_t)(load_bias+rela_va+off);unsigned int rt=(unsigned int)HOZ_R_TYPE(r->r_info);int is_rel=0;
#if defined(__x86_64__)
is_rel=(rt==8u);
#elif defined(__aarch64__)
is_rel=(rt==1027u);
#elif defined(__riscv)
is_rel=(rt==3u);
#elif defined(__arm__)
is_rel=(rt==23u);
#endif
uint64_t tgt=(uint64_t)r->r_offset;
if(is_rel&&tgt>=min_va&&tgt+sizeof(uintptr_t)<=max_va){uintptr_t *slot=(uintptr_t *)(uintptr_t)(load_bias+tgt);*slot=(uintptr_t)(load_bias+(uint64_t)r->r_addend);}
}}
}}
for(int i=0;i<npts;i++)for(int j=i+1;j<npts;j++)if(pts[j]<pts[i]){uint64_t t=pts[i];pts[i]=pts[j];pts[j]=t;}
int u=0;for(int i=0;i<npts;i++)if(u==0||pts[i]!=pts[u-1])pts[u++]=pts[i];
for(int k=0;k+1<u;k++){uint64_t a=pts[k],b=pts[k+1];int prot=0,any=0;for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=PT_LOAD||ph[i].p_memsz==0)continue;uint64_t ps=(uint64_t)ph[i].p_vaddr&~(pgsz-1ULL);uint64_t pe=((uint64_t)ph[i].p_vaddr+(uint64_t)ph[i].p_memsz+pgsz-1ULL)&~(pgsz-1ULL);if(a>=ps&&b<=pe){any=1;if(ph[i].p_flags&PF_R)prot|=PROT_READ;if(ph[i].p_flags&PF_W)prot|=PROT_WRITE;if(ph[i].p_flags&PF_X)prot|=PROT_EXEC;}}if(any)mprotect((void *)(uintptr_t)(load_bias+a),(size_t)(b-a),prot);}
ctx->base=load_bias;ctx->map_start=(uint64_t)(uintptr_t)m;ctx->end=ctx->map_start+span;ctx->found=1;return NULL;
}
#endif
"#;

const C_MIPS_FREESTANDING_RT_C: &str = r#"#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define HOZ_BUMP_SIZE 65536ULL
static long hoz_sc0(long nr){register long v0 __asm__("$2")=nr;register long a3 __asm__("$7");__asm__ volatile("syscall":"+r"(v0),"=r"(a3)::"memory","$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25");return a3?-v0:v0;}
static long hoz_sc1(long nr,long p0){register long v0 __asm__("$2")=nr;register long a0 __asm__("$4")=p0;register long a3 __asm__("$7");__asm__ volatile("syscall":"+r"(v0),"=r"(a3):"r"(a0):"memory","$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25");return a3?-v0:v0;}
static long hoz_sc3(long nr,long p0,long p1,long p2){register long v0 __asm__("$2")=nr;register long a0 __asm__("$4")=p0;register long a1 __asm__("$5")=p1;register long a2 __asm__("$6")=p2;register long a3 __asm__("$7");__asm__ volatile("syscall":"+r"(v0),"+r"(a3):"r"(a0),"r"(a1),"r"(a2):"memory","$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25");return a3?-v0:v0;}
static long hoz_sc4(long nr,long p0,long p1,long p2,long p3){register long v0 __asm__("$2")=nr;register long a0 __asm__("$4")=p0;register long a1 __asm__("$5")=p1;register long a2 __asm__("$6")=p2;register long a3 __asm__("$7")=p3;__asm__ volatile("syscall":"+r"(v0),"+r"(a3):"r"(a0),"r"(a1),"r"(a2):"memory","$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25");return a3?-v0:v0;}
static long hoz_mmap2(unsigned long addr,unsigned long len,int prot,int flags,int fd,unsigned long pgoff){
register long v0 __asm__("$2")=4210;
register long a0 __asm__("$4")=(long)addr;
register long a1 __asm__("$5")=(long)len;
register long a2 __asm__("$6")=(long)prot;
register long a3 __asm__("$7")=(long)flags;
long sp_args[6]={0,0,0,0,(long)fd,(long)pgoff};
__asm__ volatile(
  "addiu $sp,$sp,-32\n"
  "lw $8,16(%2)\n"
  "sw $8,16($sp)\n"
  "lw $8,20(%2)\n"
  "sw $8,20($sp)\n"
  "syscall\n"
  "addiu $sp,$sp,32\n"
  :"+r"(v0),"+r"(a3):"r"(sp_args),"r"(a0),"r"(a1),"r"(a2):"memory","$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25"
);
return a3?-v0:v0;
}
void *memset(void *d,int c,size_t n){unsigned char *p=(unsigned char *)d;for(size_t i=0;i<n;i++)p[i]=(unsigned char)c;return d;}
void *memcpy(void *d,const void *s,size_t n){unsigned char *p=(unsigned char *)d;const unsigned char *q=(const unsigned char *)s;for(size_t i=0;i<n;i++)p[i]=q[i];return d;}
void *memmove(void *d,const void *s,size_t n){unsigned char *p=(unsigned char *)d;const unsigned char *q=(const unsigned char *)s;if(p<q){for(size_t i=0;i<n;i++)p[i]=q[i];}else if(p>q){for(size_t i=n;i>0;i--)p[i-1]=q[i-1];}return d;}
int memcmp(const void *a,const void *b,size_t n){const unsigned char *p=(const unsigned char *)a,*q=(const unsigned char *)b;for(size_t i=0;i<n;i++)if(p[i]!=q[i])return (int)p[i]-(int)q[i];return 0;}
size_t strlen(const char *s){size_t n=0;while(s[n])n++;return n;}
int strcmp(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return (int)(unsigned char)*a-(int)(unsigned char)*b;}
char *strchr(const char *s,int c){char ch=(char)c;for(;;){if(*s==ch)return (char *)s;if(!*s)return NULL;s++;}}
unsigned long strtoul(const char *s,char **end,int base){
while(*s==' '||*s=='\t')s++;
int b=base?base:10;
if(base==0&&s[0]=='0'&&(s[1]=='x'||s[1]=='X')){b=16;s+=2;}
else if(base==16&&s[0]=='0'&&(s[1]=='x'||s[1]=='X'))s+=2;
unsigned long v=0;
while(*s){int d=-1;if(*s>='0'&&*s<='9')d=*s-'0';else if(*s>='a'&&*s<='f')d=*s-'a'+10;else if(*s>='A'&&*s<='F')d=*s-'A'+10;if(d<0||d>=b)break;v=v*(unsigned long)b+(unsigned long)d;s++;}
if(end)*end=(char *)s;
return v;
}
unsigned long long strtoull(const char *s,char **end,int base){
while(*s==' '||*s=='\t')s++;
int b=base?base:10;
if(base==0&&s[0]=='0'&&(s[1]=='x'||s[1]=='X')){b=16;s+=2;}
else if(base==16&&s[0]=='0'&&(s[1]=='x'||s[1]=='X'))s+=2;
unsigned long long v=0;
while(*s){int d=-1;if(*s>='0'&&*s<='9')d=*s-'0';else if(*s>='a'&&*s<='f')d=*s-'a'+10;else if(*s>='A'&&*s<='F')d=*s-'A'+10;if(d<0||d>=b)break;v=v*(unsigned long long)b+(unsigned long long)d;s++;}
if(end)*end=(char *)s;
return v;
}
long strtol(const char *s,char **end,int base){
while(*s==' '||*s=='\t')s++;
int neg=0;if(*s=='-'){neg=1;s++;}else if(*s=='+')s++;
unsigned long v=strtoul(s,end,base);
return neg?-(long)v:(long)v;
}
static void hoz_write_str(const char *s){(void)hoz_sc3(4004,1,(long)s,(long)strlen(s));}
static void hoz_write_err(const char *s){(void)hoz_sc3(4004,2,(long)s,(long)strlen(s));}
static void hoz_write_hex64(uint64_t v){static const char h[]="0123456789abcdef";char b[16];for(int i=15;i>=0;i--){b[i]=h[v&15u];v>>=4;}(void)hoz_sc3(4004,1,(long)b,16);}
static void hoz_write_dec(int v){char b[16];int i=15;if(v<=0){hoz_write_str("0");return;}while(v>0){b[i--]=(char)('0'+(v%10));v/=10;}(void)hoz_sc3(4004,1,(long)&b[i+1],15-i);}
static void hoz_print_ok(int k,uint64_t ret,uint64_t h){hoz_write_str("OK ");hoz_write_dec(k);hoz_write_str(" ");hoz_write_hex64(ret);hoz_write_str(" ");hoz_write_hex64(h);hoz_write_str("\n");}
static void hoz_print_trap(int k){hoz_write_str("TRAP ");hoz_write_dec(k);hoz_write_str("\n");}
static int hoz_read_at(int fd,void *buf,size_t len,unsigned long off){
if(hoz_sc3(4019,fd,(long)off,0)<0)return -1;
size_t done=0;
while(done<len){long n=hoz_sc3(4003,fd,(long)((unsigned char *)buf+done),(long)(len-done));if(n<=0)return -1;done+=(size_t)n;}
return 0;
}
struct hoz_elf32_ehdr{uint8_t e_ident[16];uint16_t e_type,e_machine;uint32_t e_version,e_entry,e_phoff,e_shoff,e_flags;uint16_t e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx;};
struct hoz_elf32_phdr{uint32_t p_type,p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_flags,p_align;};
struct hoz_phdr_ctx{const char *target;uint64_t base,map_start,end;int found;};
static const char *hoz_load_mips_elf(const char *path,struct hoz_phdr_ctx *ctx){
long fd=hoz_sc3(4005,(long)path,0,0);if(fd<0)return "open_failed";
struct hoz_elf32_ehdr eh;if(hoz_read_at((int)fd,&eh,sizeof(eh),0)!=0){hoz_sc1(4006,fd);return "bad_ehdr";}
if(eh.e_ident[0]!=0x7f||eh.e_ident[1]!='E'||eh.e_ident[2]!='L'||eh.e_ident[3]!='F'||eh.e_ident[4]!=1||(eh.e_type!=2&&eh.e_type!=3)){hoz_sc1(4006,fd);return "unsupported_elf";}
if(eh.e_phnum==0||eh.e_phnum>64||eh.e_phentsize!=sizeof(struct hoz_elf32_phdr)){hoz_sc1(4006,fd);return "bad_phdrs";}
struct hoz_elf32_phdr ph[64];
if(hoz_read_at((int)fd,ph,(size_t)eh.e_phnum*sizeof(ph[0]),eh.e_phoff)!=0){hoz_sc1(4006,fd);return "phdr_read_failed";}
uint32_t pgsz=4096u,min_va=0xffffffffu,max_va=0;uint32_t pts[128];int npts=0;
for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=1||ph[i].p_memsz==0)continue;uint32_t ps=ph[i].p_vaddr&~(pgsz-1u);uint32_t pe=(ph[i].p_vaddr+ph[i].p_memsz+pgsz-1u)&~(pgsz-1u);if(ps<min_va)min_va=ps;if(pe>max_va)max_va=pe;if(npts+2<=128){pts[npts++]=ps;pts[npts++]=pe;}}
if(min_va>=max_va||(max_va-min_va)>0x08000000u){hoz_sc1(4006,fd);return "span_invalid";}
uint32_t span=max_va-min_va;uint32_t bias=0;long m=-1;
if(eh.e_type==2){m=hoz_mmap2(min_va,span,3,0x02|0x800|0x10,-1,0);if(m!=(long)min_va)m=hoz_mmap2(min_va,span,3,0x02|0x800|0x1000,-1,0);if(m!=(long)min_va){hoz_sc1(4006,fd);return "mmap_collision";}}
else{m=hoz_mmap2(0,span,3,0x02|0x800,-1,0);if(m<0||(unsigned long)m>=0xfffff000UL){hoz_sc1(4006,fd);return "mmap_failed";}bias=(uint32_t)m-min_va;}
for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=1||ph[i].p_filesz==0)continue;if(hoz_read_at((int)fd,(void *)(uintptr_t)(bias+ph[i].p_vaddr),ph[i].p_filesz,ph[i].p_offset)!=0){hoz_sc1(4006,fd);return "seg_read_failed";}}
hoz_sc1(4006,fd);
for(int i=0;i<npts;i++)for(int j=i+1;j<npts;j++)if(pts[j]<pts[i]){uint32_t t=pts[i];pts[i]=pts[j];pts[j]=t;}
int u=0;for(int i=0;i<npts;i++)if(u==0||pts[i]!=pts[u-1])pts[u++]=pts[i];
for(int k=0;k+1<u;k++){uint32_t a=pts[k],b=pts[k+1];int prot=0,any=0;for(int i=0;i<eh.e_phnum;i++){if(ph[i].p_type!=1||ph[i].p_memsz==0)continue;uint32_t ps=ph[i].p_vaddr&~(pgsz-1u);uint32_t pe=(ph[i].p_vaddr+ph[i].p_memsz+pgsz-1u)&~(pgsz-1u);if(a>=ps&&b<=pe){any=1;if(ph[i].p_flags&4u)prot|=1;if(ph[i].p_flags&2u)prot|=2;if(ph[i].p_flags&1u)prot|=4;}}if(any)hoz_sc3(4125,(long)(bias+a),(long)(b-a),prot);}
ctx->base=(uint64_t)bias;ctx->map_start=(uint64_t)(uint32_t)m;ctx->end=ctx->map_start+(uint64_t)span;ctx->found=1;return NULL;
}
__asm__(
  ".text\n"
  ".globl hoz_mips_invoke\n"
  ".type hoz_mips_invoke,@function\n"
  "hoz_mips_invoke:\n"
  "  addiu $sp,$sp,-56\n"
  "  sw $ra,52($sp)\n"
  "  sw $s0,48($sp)\n"
  "  sw $s1,44($sp)\n"
  "  sw $s2,40($sp)\n"
  "  sw $s3,36($sp)\n"
  "  sw $s4,32($sp)\n"
  "  sw $s5,28($sp)\n"
  "  sw $fp,24($sp)\n"
  "  sw $gp,20($sp)\n"
  "  move $t9,$a0\n"
  "  move $t0,$a1\n"
  "  lw $a0,0($t0)\n"
  "  lw $a1,4($t0)\n"
  "  lw $a2,8($t0)\n"
  "  lw $a3,12($t0)\n"
  "  lw $t1,16($t0)\n"
  "  sw $t1,16($sp)\n"
  "  move $t9,$t9\n"
  "  jalr $t9\n"
  "  nop\n"
  "  lw $gp,20($sp)\n"
  "  lw $fp,24($sp)\n"
  "  lw $s5,28($sp)\n"
  "  lw $s4,32($sp)\n"
  "  lw $s3,36($sp)\n"
  "  lw $s2,40($sp)\n"
  "  lw $s1,44($sp)\n"
  "  lw $s0,48($sp)\n"
  "  lw $ra,52($sp)\n"
  "  addiu $sp,$sp,56\n"
  "  jr $ra\n"
  "  nop\n"
  ".globl _start\n"
  ".type _start,@function\n"
  "_start:\n"
  "  lw $a0,0($sp)\n"
  "  addiu $a1,$sp,4\n"
  "  addiu $sp,$sp,-16\n"
  "  jal hoz_mips_main\n"
  "  nop\n"
  "  move $a0,$v0\n"
  "  li $v0,4246\n"
  "  syscall\n"
);
extern uint32_t hoz_mips_invoke(uintptr_t fn, const uint32_t *args);
static uint8_t hoz_bump[HOZ_BUMP_SIZE] __attribute__((aligned(16)));
static size_t hoz_bump_cur=0, hoz_bump_vec_start=0;
"#;

const C_MIPS_ORACLE_MAIN_C: &str = r#"
int hoz_mips_main(int argc, char **argv) {
  if (argc >= 3 && strcmp(argv[2], "--probe-exec") == 0) {
    struct hoz_phdr_ctx ctx = { argv[1], 0, 0, 0, 0 };
    const char *err = hoz_load_mips_elf(argv[1], &ctx);
    if (err) { hoz_write_err("EXEC_LOAD_ERR:"); hoz_write_err(err); hoz_write_err("\n"); return 2; }
    return 0;
  }
  if (argc < 10) return 3;
  const char *path = argv[1];
  uint64_t va = strtoull(argv[2], NULL, 16);
  int ret_bits = (int)strtol(argv[3], NULL, 10);
  int ret_is_ptr = (int)strtol(argv[4], NULL, 10);
  int count = (int)strtol(argv[5], NULL, 10);
  unsigned int ptr_mask = (unsigned int)strtoul(argv[6], NULL, 16);
  unsigned int active_slots = (unsigned int)strtoul(argv[7], NULL, 16);
  unsigned int null_root_mask = (unsigned int)strtoul(argv[8], NULL, 16);
  const char *edge_spec = argv[9];
  unsigned int str_mask = (argc >= 12) ? (unsigned int)strtoul(argv[11], NULL, 16) : 0u;
  const char *ghash_spec = (argc >= 13) ? argv[12] : "";
  unsigned int nz_mask = (argc >= 14) ? (unsigned int)strtoul(argv[13], NULL, 16) : 0u;
  const char *precond_spec = (argc >= 15) ? argv[14] : "";
  struct hoz_phdr_ctx ctx = { path, 0, 0, 0, 0 };
  const char *err = hoz_load_mips_elf(path, &ctx);
  if (err) { hoz_write_err("EXEC_LOAD_ERR:"); hoz_write_err(err); hoz_write_err("\n"); return 2; }
  uintptr_t fn_addr = (uintptr_t)(ctx.base + va);
  struct { uint8_t *ptr; size_t len; uint8_t saved[256]; } ghash[32];
  int nghash = 0;
  if (ghash_spec && *ghash_spec) {
    const char *gp = ghash_spec;
    while (*gp && nghash < 32) {
      char *e1 = NULL, *e2 = NULL;
      unsigned long long gva = strtoull(gp, &e1, 16);
      if (!e1 || *e1 != ':') break;
      unsigned long gln = strtoul(e1 + 1, &e2, 10);
      if (gln > 256) gln = 256;
      if (gln > 0) { ghash[nghash].ptr = (uint8_t *)(uintptr_t)(ctx.base + gva); ghash[nghash].len = (size_t)gln; memcpy(ghash[nghash].saved, ghash[nghash].ptr, (size_t)gln); nghash++; }
      gp = (e2 && *e2 == ',') ? e2 + 1 : "";
    }
  }
  uint8_t arena[32][512] __attribute__((aligned(16)));
  uint64_t arena_base = (uint64_t)(uintptr_t)&arena[0][0];
  hoz_stack_anchor = arena_base;
  for (int k = 0; k < count; k++) {
    for (int gi = 0; gi < nghash; gi++) memcpy(ghash[gi].ptr, ghash[gi].saved, ghash[gi].len);
    uint64_t args64[8] = {0};
    hoz_prep_vec(k, arena, active_slots, str_mask, edge_spec, ptr_mask, 0, 0, 0, null_root_mask, nz_mask, precond_spec, args64);
    uint32_t a32[8];
    for (int i = 0; i < 8; i++) a32[i] = (uint32_t)args64[i];
    long pid = hoz_sc0(4002);
    if (pid == 0) {
      hoz_sc1(4027, 1);
      uint64_t raw_ret = (uint64_t)hoz_mips_invoke(fn_addr, a32);
      hoz_sc1(4027, 0);
      if (ret_bits == 0) raw_ret = 0;
      else if (ret_bits <= 8) raw_ret &= 0xffULL;
      else if (ret_bits <= 16) raw_ret &= 0xffffULL;
      else if (ret_bits <= 32) raw_ret &= 0xffffffffULL;
      uint64_t bump_base = (uint64_t)(uintptr_t)&hoz_bump[0];
      if (ret_is_ptr && raw_ret != 0) raw_ret = hoz_norm_ptr_ex(raw_ret, arena_base, bump_base, ctx.map_start, ctx.end);
      uint64_t buf_hash = hoz_hash_arena_ex(arena, active_slots, arena_base, bump_base, ctx.map_start, ctx.end, 0xcbf29ce484222325ULL);
      for (int gi = 0; gi < nghash; gi++) {
        for (size_t o = 0; o + 8 <= ghash[gi].len; o += 8) { uint64_t w = 0; memcpy(&w, ghash[gi].ptr + o, 8); w = hoz_norm_ptr_ex(w, arena_base, bump_base, ctx.map_start, ctx.end); buf_hash = hoz_fnv1a_64((const uint8_t *)&w, 8, buf_hash); }
        size_t rem = ghash[gi].len & 7u;
        if (rem) buf_hash = hoz_fnv1a_64(ghash[gi].ptr + (ghash[gi].len - rem), rem, buf_hash);
      }
      hoz_print_ok(k, raw_ret, buf_hash);
      hoz_sc1(4246, 0);
    }
    int st = 0;
    hoz_sc4(4007, pid, (long)&st, 0, 0);
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) hoz_print_trap(k);
  }
  return 0;
}
"#;

fn write_mips_freestanding_headers(dir: &Path) -> Result<(), String> {
    let hdrs: [(&str, &str); 13] = [
        (
            "stdint.h",
            "typedef signed char int8_t; typedef unsigned char uint8_t;\ntypedef short int16_t; typedef unsigned short uint16_t;\ntypedef int int32_t; typedef unsigned int uint32_t;\ntypedef long long int64_t; typedef unsigned long long uint64_t;\ntypedef int intptr_t; typedef unsigned int uintptr_t;\ntypedef long long intmax_t; typedef unsigned long long uintmax_t;\n#define UINTPTR_MAX 0xffffffffu\n#define UINT64_MAX 0xffffffffffffffffULL\n#define INT32_MIN (-2147483647-1)\n#define INT32_MAX 2147483647\n#define UINT32_MAX 0xffffffffu\n#define INT64_MIN (-9223372036854775807LL-1)\n#define INT64_MAX 9223372036854775807LL\n#define INT16_MIN (-32768)\n#define INT16_MAX 32767\n#define UINT16_MAX 65535u\n#define INT8_MIN (-128)\n#define INT8_MAX 127\n#define UINT8_MAX 255u\n#ifndef __SIZEOF_INT128__\n#define __int128 long long\n#endif\n",
        ),
        (
            "stddef.h",
            "typedef unsigned int size_t; typedef int ptrdiff_t;\n#ifndef NULL\n#define NULL ((void *)0)\n#endif\n",
        ),
        (
            "stdbool.h",
            "#ifndef __cplusplus\n#define bool _Bool\n#define true 1\n#define false 0\n#endif\n",
        ),
        (
            "string.h",
            "#include <stddef.h>\nvoid *memset(void *, int, size_t);\nvoid *memcpy(void *, const void *, size_t);\nvoid *memmove(void *, const void *, size_t);\nint memcmp(const void *, const void *, size_t);\nsize_t strlen(const char *);\nint strcmp(const char *, const char *);\nint strncmp(const char *, const char *, size_t);\nchar *strchr(const char *, int);\nchar *strrchr(const char *, int);\nchar *strstr(const char *, const char *);\n",
        ),
        (
            "strings.h",
            "#include <stddef.h>\n#include <string.h>\nint strcasecmp(const char *, const char *);\nint strncasecmp(const char *, const char *, size_t);\n",
        ),
        (
            "stdlib.h",
            "#include <stddef.h>\nunsigned long strtoul(const char *, char **, int);\nunsigned long long strtoull(const char *, char **, int);\nlong strtol(const char *, char **, int);\nlong long strtoll(const char *, char **, int);\nint abs(int);\n",
        ),
        ("stdio.h", "#include <stddef.h>\n"),
        (
            "math.h",
            "double fabs(double);\nfloat fabsf(float);\ndouble sqrt(double);\nfloat sqrtf(float);\ndouble floor(double);\ndouble ceil(double);\n",
        ),
        (
            "limits.h",
            "#define CHAR_BIT 8\n#define INT_MIN (-2147483647-1)\n#define INT_MAX 2147483647\n#define UINT_MAX 0xffffffffu\n#define LONG_MAX 2147483647L\n#define LLONG_MAX 9223372036854775807LL\n",
        ),
        ("inttypes.h", "#include <stdint.h>\n"),
        ("errno.h", "extern int errno;\n"),
        (
            "ctype.h",
            "int isdigit(int);\nint isspace(int);\nint tolower(int);\n",
        ),
        ("stdarg.h", "typedef __builtin_va_list va_list;\n"),
    ];
    for (name, body) in hdrs {
        std::fs::write(dir.join(name), body).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn is_thumb_va(analysis: &Analysis, va: u64) -> bool {
    if analysis.layout.architecture == Architecture::Thumb {
        return true;
    }
    if analysis.layout.architecture != Architecture::Arm {
        return false;
    }
    if analysis.layout.architecture_at(va) == Architecture::Thumb {
        return true;
    }
    // Check decoded instruction width if mode spans are absent on stripped binaries.
    if let Some(idx) = analysis.instruction_index(va)
        && analysis.instruction_size_at(idx) == Some(2)
    {
        return true;
    }
    false
}

const NATIVE_ORACLE_C: &str = r#"#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
"#;

const NATIVE_ORACLE_MAIN_C: &str = r#"typedef uintptr_t hoz_arg_t;
typedef uint64_t(*fn64_t)(hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t);
typedef uint32_t(*fn32_t)(hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t);
typedef uint16_t(*fn16_t)(hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t);
typedef uint8_t(*fn8_t)(hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t);
typedef void(*fn0_t)(hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t,hoz_arg_t);
static int hoz_probe_dlopen(const char *so_path,int is_qemu){
setvbuf(stdout,NULL,_IONBF,0);setvbuf(stderr,NULL,_IONBF,0);
#ifdef __linux__
if(hoz_apply_rlimits((rlim_t)(512ULL*1024ULL*1024ULL))!=0||hoz_install_dlopen_seccomp(is_qemu)!=0)return 4;
#else
(void)is_qemu;
#endif
void *handle=dlopen(so_path,RTLD_NOW|RTLD_LOCAL);if(!handle){const char *e=dlerror();fprintf(stderr,"DLOPEN_ERR:%s\n",e?e:"unknown");fflush(stderr);return 2;}
struct hoz_phdr_ctx ctx={so_path,0,0,0,0};dl_iterate_phdr(hoz_phdr_cb,&ctx);if(!ctx.found){fprintf(stderr,"DLOPEN_ERR:phdr_not_found\n");fflush(stderr);dlclose(handle);return 2;}
dlclose(handle);return 0;
}
static int hoz_probe_exec(const char *path,int is_qemu){
setvbuf(stdout,NULL,_IONBF,0);setvbuf(stderr,NULL,_IONBF,0);
#ifdef __linux__
if(hoz_apply_rlimits((rlim_t)(512ULL*1024ULL*1024ULL))!=0||hoz_install_dlopen_seccomp(is_qemu)!=0)return 4;
struct hoz_phdr_ctx ctx={path,0,0,0,0};const char *err=hoz_load_static_elf(path,&ctx);if(err){fprintf(stderr,"EXEC_LOAD_ERR:%s\n",err);fflush(stderr);return 2;}
return 0;
#else
(void)path;(void)is_qemu;return 2;
#endif
}
#ifdef __x86_64__
extern uint64_t hoz_x64_invoke(uintptr_t fn, const uint64_t *args);
__asm__(
  ".text\n"
  ".globl hoz_x64_invoke\n"
  ".type hoz_x64_invoke,@function\n"
  "hoz_x64_invoke:\n"
  "  sub $24,%rsp\n"
  "  mov %rdi,%r11\n"
  "  mov %rsi,%r10\n"
  "  mov 48(%r10),%rax\n"
  "  mov %rax,0(%rsp)\n"
  "  mov 56(%r10),%rax\n"
  "  mov %rax,8(%rsp)\n"
  "  mov 0(%r10),%rdi\n"
  "  mov 8(%r10),%rsi\n"
  "  mov 16(%r10),%rdx\n"
  "  mov 24(%r10),%rcx\n"
  "  mov 32(%r10),%r8\n"
  "  mov 40(%r10),%r9\n"
  "  xor %eax,%eax\n"
  "  call *%r11\n"
  "  add $24,%rsp\n"
  "  ret\n"
);
#endif
static int hoz_run_oracle_child(const char *so_path,uint64_t va,int ret_bits,int ret_is_ptr,int count,unsigned int ptr_mask,unsigned int active_slots,unsigned int null_root_mask,const char *edge_spec,int is_qemu,unsigned int str_mask,const char *ghash_spec,unsigned int nz_mask,const char *precond_spec,int is_static,int is_thumb){
setvbuf(stdout,NULL,_IONBF,0);setvbuf(stderr,NULL,_IONBF,0);
#ifdef __linux__
hoz_init_runtime_anchors();
if(hoz_apply_rlimits((rlim_t)(512ULL*1024ULL*1024ULL))!=0||hoz_install_dlopen_seccomp(is_qemu)!=0)return 4;
#else
(void)is_qemu;
#endif
hoz_interpose_init();
void *handle=NULL;struct hoz_phdr_ctx ctx={so_path,0,0,0,0};
if(is_static){
#ifdef __linux__
const char *err=hoz_load_static_elf(so_path,&ctx);if(err){fprintf(stderr,"EXEC_LOAD_ERR:%s\n",err);fflush(stderr);return 2;}
#else
return 2;
#endif
}else{
handle=dlopen(so_path,RTLD_NOW|RTLD_LOCAL);if(!handle){const char *e=dlerror();fprintf(stderr,"DLOPEN_ERR:%s\n",e?e:"unknown");fflush(stderr);return 2;}
dl_iterate_phdr(hoz_phdr_cb,&ctx);if(!ctx.found){dlclose(handle);return 2;}
hoz_refresh_dso_anchors(so_path);
}
uintptr_t fn_addr=(uintptr_t)(ctx.base+va)|(is_thumb?(uintptr_t)1u:(uintptr_t)0u);hoz_install_trap_signals();
struct hoz_ghash_entry { uint8_t *ptr; size_t len; uint8_t saved[256]; };
struct hoz_ghash_entry ghash[32]; int nghash=0;
if(ghash_spec&&*ghash_spec){const char *gp=ghash_spec;while(*gp&&nghash<32){char *e1=NULL,*e2=NULL;unsigned long long gva=strtoull(gp,&e1,16);if(!e1||*e1!=':')break;unsigned long gln=strtoul(e1+1,&e2,10);if(gln>256)gln=256;if(gln>0){ghash[nghash].ptr=(uint8_t *)(uintptr_t)(ctx.base+gva);ghash[nghash].len=(size_t)gln;memcpy(ghash[nghash].saved,ghash[nghash].ptr,(size_t)gln);nghash++;}gp=(e2&&*e2==',')?e2+1:"";}}
#ifdef __linux__
if(hoz_install_compute_seccomp(is_qemu)!=0)return 4;
#endif
uint8_t arena_stack[32][512] __attribute__((aligned(16)));uint8_t (*arena)[512]=arena_stack;hoz_stack_anchor=(uint64_t)(uintptr_t)&arena_stack[0][0];
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
void *amap=mmap((void *)0x20010000ULL,sizeof(arena_stack),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);if(amap!=MAP_FAILED)arena=(uint8_t (*)[512])amap;
#endif
uint64_t arena_base=(uint64_t)(uintptr_t)&arena[0][0];
for(int k=0;k<count;k++){
for(int gi=0;gi<nghash;gi++)memcpy(ghash[gi].ptr,ghash[gi].saved,ghash[gi].len);
uint64_t args[8]={0};hoz_prep_vec(k,arena,active_slots,str_mask,edge_spec,ptr_mask,0,0,0,null_root_mask,nz_mask,precond_spec,args);
hoz_arg_t a0=(hoz_arg_t)args[0],a1=(hoz_arg_t)args[1],a2=(hoz_arg_t)args[2],a3=(hoz_arg_t)args[3],a4=(hoz_arg_t)args[4],a5=(hoz_arg_t)args[5],a6=(hoz_arg_t)args[6],a7=(hoz_arg_t)args[7];
if(sigsetjmp(hoz_jmp,1)!=0){hoz_jmp_armed=0;hoz_interpose_active=0;alarm(0);for(int gi=0;gi<nghash;gi++)memcpy(ghash[gi].ptr,ghash[gi].saved,ghash[gi].len);printf("TRAP %d\n",k);fflush(stdout);continue;}
hoz_bump_cur=(hoz_bump_cur+15)&~(size_t)15;hoz_bump_vec_start=hoz_bump_cur;uint64_t bump_base=(uint64_t)(uintptr_t)&hoz_bump[hoz_bump_vec_start];hoz_interpose_active=1;hoz_jmp_armed=1;alarm(1);uint64_t raw_ret=0;
if(ret_is_ptr&&sizeof(void*)==4)ret_bits=32;
#ifdef __x86_64__
raw_ret=hoz_x64_invoke(fn_addr,args);
if(ret_bits==0)raw_ret=0;
else if(ret_bits<=8)raw_ret&=0xffULL;
else if(ret_bits<=16)raw_ret&=0xffffULL;
else if(ret_bits<=32)raw_ret&=0xffffffffULL;
#else
if(ret_bits==0)((fn0_t)fn_addr)(a0,a1,a2,a3,a4,a5,a6,a7);
else if(ret_bits<=8)raw_ret=(uint64_t)((fn8_t)fn_addr)(a0,a1,a2,a3,a4,a5,a6,a7);
else if(ret_bits<=16)raw_ret=(uint64_t)((fn16_t)fn_addr)(a0,a1,a2,a3,a4,a5,a6,a7);
else if(ret_bits<=32)raw_ret=(uint64_t)((fn32_t)fn_addr)(a0,a1,a2,a3,a4,a5,a6,a7);
else raw_ret=((fn64_t)fn_addr)(a0,a1,a2,a3,a4,a5,a6,a7);
#endif
alarm(0);hoz_jmp_armed=0;hoz_interpose_active=0;
if(ret_is_ptr&&raw_ret!=0)raw_ret=hoz_norm_ptr_ex(raw_ret,arena_base,bump_base,ctx.map_start,ctx.end);
uint64_t buf_hash=hoz_hash_arena_ex(arena,active_slots,arena_base,bump_base,ctx.map_start,ctx.end,0xcbf29ce484222325ULL);
for(int gi=0;gi<nghash;gi++){for(size_t o=0;o+8<=ghash[gi].len;o+=8){uint64_t w=0;memcpy(&w,ghash[gi].ptr+o,8);w=hoz_norm_ptr_ex(w,arena_base,bump_base,ctx.map_start,ctx.end);buf_hash=hoz_fnv1a_64((const uint8_t *)&w,8,buf_hash);}size_t rem=ghash[gi].len&7u;if(rem)buf_hash=hoz_fnv1a_64(ghash[gi].ptr+(ghash[gi].len-rem),rem,buf_hash);memcpy(ghash[gi].ptr,ghash[gi].saved,ghash[gi].len);}
printf("OK %d %016llx %016llx\n",k,(unsigned long long)raw_ret,(unsigned long long)buf_hash);fflush(stdout);
}
return 0;
}
int main(int argc,char **argv){
if(argc>=3&&strcmp(argv[2],"--probe")==0)HOZ_FORK_RUN(hoz_probe_dlopen(argv[1],(argc>=4)?atoi(argv[3]):0));
if(argc>=3&&strcmp(argv[2],"--probe-exec")==0)HOZ_FORK_RUN(hoz_probe_exec(argv[1],(argc>=4)?atoi(argv[3]):0));
if(argc<10)return 3;
HOZ_FORK_RUN(hoz_run_oracle_child(argv[1],strtoull(argv[2],NULL,16),atoi(argv[3]),atoi(argv[4]),atoi(argv[5]),(unsigned int)strtoul(argv[6],NULL,16),(unsigned int)strtoul(argv[7],NULL,16),(unsigned int)strtoul(argv[8],NULL,16),argv[9],(argc>=11)?atoi(argv[10]):0,(argc>=12)?(unsigned int)strtoul(argv[11],NULL,16):0,(argc>=13)?argv[12]:"",(argc>=14)?(unsigned int)strtoul(argv[13],NULL,16):0,(argc>=15)?argv[14]:"",(argc>=16)?atoi(argv[15]):0,(argc>=17)?atoi(argv[16]):0));
}
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertifyGrade {
    Agrees,
    TentativeZirAgrees,
    Differs,
    Unchecked,
    CompileFailed,
}

impl CertifyGrade {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::TentativeZirAgrees => "tentative_zir_agrees",
            Self::Differs => "differs",
            Self::Unchecked => "unchecked",
            Self::CompileFailed => "compile_failed",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CertifyMismatch {
    pub vector: usize,
    pub oracle: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CertifyFunctionResult {
    pub va: String,
    pub name: String,
    pub grade: CertifyGrade,
    pub reason: String,
    pub agreed_vectors: usize,
    pub tested_vectors: usize,
    pub reached_blocks: usize,
    pub total_blocks: usize,
    pub unreached_block_vas: Vec<String>,
    pub oracles_used: Vec<String>,
    pub self_referential_oracle: bool,
    pub blind_spots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mismatch: Option<CertifyMismatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_error: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OracleMode {
    Auto,
    Native,
    Qemu,
    Zir,
    Wasmi,
}

impl OracleMode {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "native" => Ok(Self::Native),
            "qemu" => Ok(Self::Qemu),
            "zir" => Ok(Self::Zir),
            "wasmi" => Ok(Self::Wasmi),
            other => Err(format!(
                "Invalid --oracle '{other}' (expected auto, native, qemu, zir, or wasmi)."
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CertifyReport {
    pub total: usize,
    pub agrees: usize,
    pub tentative_zir_agrees: usize,
    pub differs: usize,
    pub unchecked: usize,
    pub compile_failed: usize,
    pub oracles_available: Vec<String>,
    pub self_referential_oracle: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_from_total: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub budget_reached: bool,
    pub elapsed_ms: u64,
    pub functions: Vec<CertifyFunctionResult>,
}

struct CertifyCliArgs {
    location: String,
    count: usize,
    steps: u64,
    workers: usize,
    json: bool,
    unsafe_host_exec: bool,
    oracle: OracleMode,
    max_functions: Option<usize>,
    timeout_ms: u64,
    binary_path: PathBuf,
    launch: Launch,
}

fn next_u64_arg(
    iter: &mut impl Iterator<Item = OsString>,
    flag: &str,
    lo: u64,
    hi: u64,
) -> Result<u64, String> {
    let v = iter
        .next()
        .ok_or_else(|| format!("Supply {lo}..={hi} after {flag}."))?
        .into_string()
        .map_err(|_| format!("Expected UTF-8 integer after {flag}."))?;
    Ok(v.parse::<u64>()
        .map_err(|_| format!("Invalid {flag} '{v}'."))?
        .clamp(lo, hi))
}

fn parse_certify_args(args: impl Iterator<Item = OsString>) -> Result<CertifyCliArgs, String> {
    let profile = HostComputeProfile::detect();
    let mut workers_spec: Option<String> = None;
    let mut count = DEFAULT_VECTOR_COUNT;
    let mut steps = DEFAULT_MAX_STEPS;
    let mut json = false;
    let mut unsafe_host_exec = false;
    let mut oracle = OracleMode::Auto;
    let mut max_functions: Option<usize> = None;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut raw_spec: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut options = true;
    const USAGE: &str = "Usage: zeus certify <BINARY> <VA|all> [--count N] [--steps N] [--workers auto|N] [--oracle auto|native|qemu|zir|wasmi] [--max-functions N] [--timeout-ms MS] [--json] [--unsafe-host-exec]";

    let mut iter = args;
    while let Some(arg) = iter.next() {
        if options && arg == "--" {
            options = false;
        } else if options && (arg == "-h" || arg == "--help") {
            return Err(USAGE.into());
        } else if options && arg == "--json" {
            json = true;
        } else if options && arg == "--unsafe-host-exec" {
            unsafe_host_exec = true;
        } else if options && arg == "--count" {
            count = next_u64_arg(&mut iter, "--count", 1, 64)? as usize;
        } else if options && arg == "--steps" {
            steps = next_u64_arg(&mut iter, "--steps", 64, 500_000)?;
        } else if options && arg == "--workers" {
            let v = iter
                .next()
                .ok_or("Supply 'auto' or 1..=256 after --workers.")?
                .into_string()
                .map_err(|_| "Expected UTF-8 text after --workers.")?;
            workers_spec = Some(v);
        } else if options && arg == "--oracle" {
            let v = iter
                .next()
                .ok_or("Supply auto|native|zir after --oracle.")?
                .into_string()
                .map_err(|_| "Expected UTF-8 text after --oracle.")?;
            oracle = OracleMode::parse(&v)?;
        } else if options && arg == "--max-functions" {
            max_functions = Some(next_u64_arg(&mut iter, "--max-functions", 1, 10_000)? as usize);
        } else if options && arg == "--timeout-ms" {
            timeout_ms = next_u64_arg(&mut iter, "--timeout-ms", 100, 120_000)?;
        } else if options && arg == "--raw" {
            let v = iter
                .next()
                .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw.")?
                .into_string()
                .map_err(|_| "Expected UTF-8 text after --raw.")?;
            raw_spec = Some(v);
        } else if options && arg.to_string_lossy().starts_with('-') {
            return Err(format!("Unknown certify flag '{}'.", arg.to_string_lossy()));
        } else {
            positionals.push(arg.to_string_lossy().into_owned());
        }
    }

    if positionals.len() != 2 {
        return Err(USAGE.into());
    }
    let binary_str = positionals[0].clone();
    let location = positionals[1].clone();
    let mut launch_args: Vec<OsString> = Vec::new();
    if let Some(raw) = raw_spec {
        launch_args.push(OsString::from("--raw"));
        launch_args.push(OsString::from(raw));
    }
    launch_args.push(OsString::from("--"));
    launch_args.push(OsString::from(&binary_str));
    let launch = Launch::parse(launch_args.into_iter())?;
    let workers = profile.resolve_workers(workers_spec.as_deref())?;

    Ok(CertifyCliArgs {
        location,
        count,
        steps,
        workers,
        json,
        unsafe_host_exec,
        oracle,
        max_functions,
        timeout_ms,
        binary_path: PathBuf::from(binary_str),
        launch,
    })
}

fn is_tiny_fatal_wrapper(analysis: &Analysis, va: u64, sz: u64) -> bool {
    if sz > 64 {
        return false;
    }
    let Some(body) = analysis.decode_provisional_function_body(va, 16) else {
        return false;
    };
    if body.instructions.is_empty()
        || body
            .instructions
            .iter()
            .any(|ins| ins.flow == zeus_arch::decode::Flow::Return)
    {
        return false;
    }
    body.instructions.iter().any(|ins| {
        if !matches!(
            ins.flow,
            zeus_arch::decode::Flow::Call | zeus_arch::decode::Flow::Jump
        ) {
            return false;
        }
        let Some(tgt) = ins.target else {
            return false;
        };
        let Some(name) = analysis.display_name(tgt) else {
            return false;
        };
        let low = name.to_ascii_lowercase();
        low.contains("_assert")
            || low.contains("_fatal")
            || low.contains("abort")
            || low.contains("exit")
    })
}

fn select_all_target_vas(analysis: &Analysis, max_functions: usize) -> (Vec<u64>, usize) {
    let wasm_exported_vas: BTreeSet<u64> = if analysis.layout.architecture == Architecture::Wasm
        && let Some(wm) = analysis.layout.wasm.as_deref()
    {
        wm.exports
            .iter()
            .filter(|e| e.kind == 0)
            .filter_map(|e| wm.func_va(e.index))
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut vas: Vec<(u8, u64, u64)> = analysis
        .functions
        .iter()
        .filter(|f| {
            f.end > f.start
                && !f.name.starts_with("stub_")
                && !f.name.ends_with("@plt")
                && !f.name.starts_with('.')
                && analysis
                    .layout
                    .section(f.start)
                    .is_none_or(|s| !matches!(s.name.as_str(), ".plt" | ".plt.sec" | ".plt.got"))
        })
        .map(|f| {
            let sz = f.end.saturating_sub(f.start);
            let tier = if analysis.layout.architecture == Architecture::Wasm {
                if wasm_exported_vas.contains(&f.start) {
                    match sz {
                        16..=4096 => 0,
                        _ => 1,
                    }
                } else {
                    match sz {
                        32..=512 => 2,
                        _ => 3,
                    }
                }
            } else if analysis.noreturn_functions.contains(&f.start)
                || is_tiny_fatal_wrapper(analysis, f.start, sz)
            {
                4
            } else {
                match sz {
                    32..=512 => 0,
                    513..=4096 => 1,
                    16..=31 => 2,
                    _ => 3,
                }
            };
            (tier, sz, f.start)
        })
        .collect();
    let total = vas.len();
    vas.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    vas.truncate(max_functions);
    (vas.into_iter().map(|(_, _, va)| va).collect(), total)
}

pub(crate) fn run_certify_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let cfg = parse_certify_args(args)?;
    let mut sess = session::Session::new(cfg.launch);
    let max_fns = cfg.max_functions.unwrap_or(DEFAULT_MAX_FUNCTIONS);
    let doc = if cfg.location.trim().eq_ignore_ascii_case("all") {
        let mut lazy_doc = sess.open_document_lazy(&mut |_| {})?;
        if lazy_doc.analysis.functions.is_empty() {
            sess.open_document(&mut |_| {})?
        } else {
            let (selected, _) = select_all_target_vas(&lazy_doc.analysis, max_fns);
            let a_mut = &mut std::sync::Arc::make_mut(&mut lazy_doc).analysis;
            for va in selected {
                a_mut.ensure_function_decoded(va);
            }
            lazy_doc
        }
    } else {
        let mut lazy_doc = sess.open_document_lazy(&mut |_| {})?;
        let va = resolve_location_va(&lazy_doc.analysis, &cfg.location)?;
        std::sync::Arc::make_mut(&mut lazy_doc)
            .analysis
            .ensure_function_decoded(va);
        lazy_doc
    };
    let report = certify_analysis(
        &doc.analysis,
        Some(&cfg.binary_path),
        None,
        &cfg.location,
        cfg.count,
        cfg.steps,
        cfg.workers,
        cfg.unsafe_host_exec,
        cfg.oracle,
        cfg.max_functions,
        cfg.timeout_ms,
    )?;
    if cfg.json {
        Ok(CliOutput::Json(
            serde_json::to_value(&report).map_err(|e| e.to_string())?,
        ))
    } else {
        Ok(CliOutput::Text(format_certify_text(&report)))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_certify_mcp(
    analysis: &Analysis,
    binary_path: Option<&Path>,
    types: Option<&TypeLibrary>,
    location: &str,
    count: usize,
    steps: u64,
    workers_spec: Option<&str>,
    unsafe_host_exec: bool,
    oracle_spec: Option<&str>,
    max_functions: Option<usize>,
    timeout_ms: Option<u64>,
) -> Result<Value, String> {
    let workers = HostComputeProfile::detect().resolve_workers(workers_spec)?;
    let oracle = oracle_spec
        .map(OracleMode::parse)
        .transpose()?
        .unwrap_or(OracleMode::Auto);
    let report = certify_analysis(
        analysis,
        binary_path,
        types,
        location,
        count.clamp(1, 64),
        steps.clamp(64, 500_000),
        workers,
        unsafe_host_exec,
        oracle,
        max_functions.map(|n| n.clamp(1, 10_000)),
        timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).clamp(100, 120_000),
    )?;
    serde_json::to_value(&report).map_err(|e| e.to_string())
}

fn format_certify_text(report: &CertifyReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# certify: total={} agrees={} tentative_zir_agrees={} differs={} unchecked={} compile_failed={} oracles=[{}] self_referential_oracle={} ({}ms)",
        report.total,
        report.agrees,
        report.tentative_zir_agrees,
        report.differs,
        report.unchecked,
        report.compile_failed,
        report.oracles_available.join(", "),
        report.self_referential_oracle,
        report.elapsed_ms
    );
    for f in &report.functions {
        let _ = write!(
            out,
            "{:12} {:24} {:20} vec={}/{} cov={}/{} ({}ms)",
            f.va,
            f.name,
            f.grade.as_str(),
            f.agreed_vectors,
            f.tested_vectors,
            f.reached_blocks,
            f.total_blocks,
            f.elapsed_ms,
        );
        if let Some(m) = &f.mismatch {
            let _ = write!(out, " mismatch[{}@{}: {}]", m.oracle, m.vector, m.reason);
        } else if let Some(err) = &f.compile_error {
            let _ = write!(out, " err={}", err.lines().next().unwrap_or(err));
        } else if !f.blind_spots.is_empty() {
            let _ = write!(out, " blind_spots=[{}]", f.blind_spots.join("; "));
        } else if !f.reason.is_empty() {
            let _ = write!(out, " reason={}", f.reason);
        }
        out.push('\n');
    }
    out
}

#[derive(Clone, Copy, Debug)]
struct QemuExecConfig {
    emulator: &'static str,
    sysroot: &'static str,
}

#[derive(Clone)]
struct NativeOracleRunner {
    bin_path: PathBuf,
    compiler: &'static str,
    qemu: Option<QemuExecConfig>,
    is_static_elf: bool,
    is_thumb: bool,
    clang_mips_target: Option<&'static str>,
    so_path: PathBuf,
    label: String,
}

struct NativeOracleSetup {
    _dir: Option<tempfile::TempDir>,
    runner: Option<NativeOracleRunner>,
    note: Option<String>,
}

impl NativeOracleSetup {
    fn none(note: Option<String>) -> Self {
        Self {
            _dir: None,
            runner: None,
            note,
        }
    }
}

struct TimedOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn run_command_with_timeout(
    cmd: &mut Command,
    dir: &Path,
    tag: &str,
    timeout: Duration,
) -> Result<TimedOutput, String> {
    let out_path = dir.join(format!("{tag}.out"));
    let err_path = dir.join(format!("{tag}.err"));
    let out_f = std::fs::File::create(&out_path).map_err(|e| e.to_string())?;
    let err_f = std::fs::File::create(&err_path).map_err(|e| e.to_string())?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f));
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{tag} timed out after {}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.to_string());
            }
        }
    };
    let stdout = std::fs::read_to_string(&out_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    Ok(TimedOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ElfDynKind {
    SharedObject,
    Pie { has_df1_pie: bool },
    StaticExec,
}

fn elf_read_u16(raw: &[u8], off: usize, is_be: bool) -> Option<u16> {
    let b: [u8; 2] = raw.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if is_be {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    })
}

fn elf_read_u32(raw: &[u8], off: usize, is_be: bool) -> Option<u32> {
    let b: [u8; 4] = raw.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if is_be {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

fn elf_read_u64(raw: &[u8], off: usize, is_be: bool) -> Option<u64> {
    let b: [u8; 8] = raw.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if is_be {
        u64::from_be_bytes(b)
    } else {
        u64::from_le_bytes(b)
    })
}

fn elf_header_layout(raw: &[u8]) -> Result<(bool, bool, usize, usize, usize), &'static str> {
    if raw.len() < 64 || raw.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err("no_native_oracle:not_et_dyn_elf");
    }
    let is_64 = match raw[4] {
        1 => false,
        2 => true,
        _ => return Err("no_native_oracle:not_et_dyn_elf"),
    };
    let is_be = raw[5] == 2;
    let e_type = elf_read_u16(raw, 16, is_be);
    if e_type != Some(3) {
        return Err("no_native_oracle:not_et_dyn_elf");
    }
    let (phoff, phentsize, phnum) = if is_64 {
        (
            elf_read_u64(raw, 32, is_be).ok_or("no_native_oracle:not_et_dyn_elf")? as usize,
            usize::from(elf_read_u16(raw, 54, is_be).ok_or("no_native_oracle:not_et_dyn_elf")?),
            usize::from(elf_read_u16(raw, 56, is_be).ok_or("no_native_oracle:not_et_dyn_elf")?),
        )
    } else {
        (
            elf_read_u32(raw, 28, is_be).ok_or("no_native_oracle:not_et_dyn_elf")? as usize,
            usize::from(elf_read_u16(raw, 42, is_be).ok_or("no_native_oracle:not_et_dyn_elf")?),
            usize::from(elf_read_u16(raw, 44, is_be).ok_or("no_native_oracle:not_et_dyn_elf")?),
        )
    };
    Ok((is_64, is_be, phoff, phentsize, phnum))
}

fn classify_et_dyn_elf(raw: &[u8]) -> Result<ElfDynKind, &'static str> {
    let (is_64, is_be, phoff, phentsize, phnum) = elf_header_layout(raw)?;
    let mut has_interp = false;
    let mut has_df1_pie = false;
    for idx in 0..phnum {
        let Some(off) = idx
            .checked_mul(phentsize)
            .and_then(|d| phoff.checked_add(d))
        else {
            break;
        };
        if phentsize < 32 || off.checked_add(phentsize).is_none_or(|e| e > raw.len()) {
            break;
        }
        let Some(p_type) = elf_read_u32(raw, off, is_be) else {
            break;
        };
        if p_type == 3 {
            has_interp = true;
        } else if p_type == 2 {
            let (d_off, d_sz, step) = if is_64 && phentsize >= 56 {
                let Some(o) = elf_read_u64(raw, off + 8, is_be) else {
                    continue;
                };
                let Some(s) = elf_read_u64(raw, off + 32, is_be) else {
                    continue;
                };
                (o as usize, s as usize, 16usize)
            } else if !is_64 && phentsize >= 32 {
                let Some(o) = elf_read_u32(raw, off + 4, is_be) else {
                    continue;
                };
                let Some(s) = elf_read_u32(raw, off + 16, is_be) else {
                    continue;
                };
                (o as usize, s as usize, 8usize)
            } else {
                continue;
            };
            let end = d_off.saturating_add(d_sz).min(raw.len());
            let mut cur = d_off;
            while cur.checked_add(step).is_some_and(|e| e <= end) {
                let (tag, val) = if is_64 {
                    let (Some(t), Some(v)) = (
                        elf_read_u64(raw, cur, is_be),
                        elf_read_u64(raw, cur + 8, is_be),
                    ) else {
                        break;
                    };
                    (t, v)
                } else {
                    let (Some(t), Some(v)) = (
                        elf_read_u32(raw, cur, is_be),
                        elf_read_u32(raw, cur + 4, is_be),
                    ) else {
                        break;
                    };
                    (u64::from(t), u64::from(v))
                };
                if tag == 0 {
                    break;
                }
                if tag == DT_FLAGS_1 && (val & DF_1_PIE) != 0 {
                    has_df1_pie = true;
                }
                cur += step;
            }
        }
    }
    if has_interp || has_df1_pie {
        Ok(ElfDynKind::Pie { has_df1_pie })
    } else {
        Ok(ElfDynKind::SharedObject)
    }
}

fn clear_elf_df1_pie(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (is_64, is_be, phoff, phentsize, phnum) = elf_header_layout(raw)?;
    let mut patched = raw.to_vec();
    for idx in 0..phnum {
        let Some(off) = idx
            .checked_mul(phentsize)
            .and_then(|d| phoff.checked_add(d))
        else {
            break;
        };
        if phentsize < 32 || off.checked_add(phentsize).is_none_or(|e| e > patched.len()) {
            break;
        }
        if elf_read_u32(&patched, off, is_be) != Some(2) {
            continue;
        }
        let (d_off, d_sz, step) = if is_64 && phentsize >= 56 {
            let (Some(o), Some(s)) = (
                elf_read_u64(&patched, off + 8, is_be),
                elf_read_u64(&patched, off + 32, is_be),
            ) else {
                continue;
            };
            (o as usize, s as usize, 16usize)
        } else if !is_64 && phentsize >= 32 {
            let (Some(o), Some(s)) = (
                elf_read_u32(&patched, off + 4, is_be),
                elf_read_u32(&patched, off + 16, is_be),
            ) else {
                continue;
            };
            (o as usize, s as usize, 8usize)
        } else {
            continue;
        };
        let end = d_off.saturating_add(d_sz).min(patched.len());
        let mut cur = d_off;
        while cur.checked_add(step).is_some_and(|e| e <= end) {
            let (tag, val) = if is_64 {
                let (Some(t), Some(v)) = (
                    elf_read_u64(&patched, cur, is_be),
                    elf_read_u64(&patched, cur + 8, is_be),
                ) else {
                    break;
                };
                (t, v)
            } else {
                let (Some(t), Some(v)) = (
                    elf_read_u32(&patched, cur, is_be),
                    elf_read_u32(&patched, cur + 4, is_be),
                ) else {
                    break;
                };
                (u64::from(t), u64::from(v))
            };
            if tag == 0 {
                break;
            }
            if tag == DT_FLAGS_1 && (val & DF_1_PIE) != 0 {
                let cleared = val & !DF_1_PIE;
                if is_64 {
                    let bytes = if is_be {
                        cleared.to_be_bytes()
                    } else {
                        cleared.to_le_bytes()
                    };
                    if let Some(dst) = patched.get_mut(cur + 8..cur + 16) {
                        dst.copy_from_slice(&bytes);
                    }
                } else {
                    let v32 = cleared as u32;
                    let bytes = if is_be {
                        v32.to_be_bytes()
                    } else {
                        v32.to_le_bytes()
                    };
                    if let Some(dst) = patched.get_mut(cur + 4..cur + 8) {
                        dst.copy_from_slice(&bytes);
                    }
                }
            }
            cur += step;
        }
    }
    Ok(patched)
}

fn classify_elf_target(raw: &[u8]) -> Result<ElfDynKind, &'static str> {
    if raw.len() >= 64 && raw.get(..4) == Some(b"\x7fELF".as_slice()) {
        let is_be = raw[5] == 2;
        if elf_read_u16(raw, 16, is_be) == Some(2) {
            return match raw[4] {
                1 | 2 => Ok(ElfDynKind::StaticExec),
                _ => Err("no_native_oracle:unsupported_elf_type"),
            };
        }
    }
    classify_et_dyn_elf(raw)
}

fn prepare_native_oracle(
    analysis: &Analysis,
    binary_path: Option<&Path>,
    unsafe_host_exec: bool,
    oracle_mode: OracleMode,
) -> NativeOracleSetup {
    if oracle_mode == OracleMode::Zir {
        return NativeOracleSetup::none(None);
    }
    if !unsafe_host_exec {
        return NativeOracleSetup::none(Some(
            "native_oracle_disabled:pass_--unsafe-host-exec_to_enable".into(),
        ));
    }
    if cfg!(not(target_os = "linux")) {
        return NativeOracleSetup::none(Some("no_native_oracle:non_linux_host".into()));
    }
    let Some(path) = binary_path else {
        return NativeOracleSetup::none(Some("no_native_oracle:missing_binary_path".into()));
    };
    if analysis.layout.format != "ELF" {
        return NativeOracleSetup::none(Some("no_native_oracle:not_et_dyn_elf".into()));
    }
    let elf_kind = match classify_elf_target(&analysis.bytes) {
        Ok(kind) => kind,
        Err(reason) => return NativeOracleSetup::none(Some(reason.into())),
    };
    let mut is_static_elf = matches!(elf_kind, ElfDynKind::StaticExec);
    let Ok(abs_so) = std::fs::canonicalize(path) else {
        return NativeOracleSetup::none(Some("no_native_oracle:unreadable_path".into()));
    };
    let (compiler, qemu, is_thumb, label) =
        match (analysis.layout.architecture, analysis.layout.endian) {
            (Architecture::X86_64, _) if cfg!(target_arch = "x86_64") => {
                ("cc", None, false, "native_x86_64")
            }
            (Architecture::Arm64, _) if cfg!(target_arch = "aarch64") => {
                ("cc", None, false, "native_aarch64")
            }
            (Architecture::Arm64, _) if cfg!(target_arch = "x86_64") => (
                "aarch64-linux-gnu-gcc",
                Some(QemuExecConfig {
                    emulator: "qemu-aarch64",
                    sysroot: "/usr/aarch64-linux-gnu",
                }),
                false,
                "qemu_aarch64",
            ),
            (Architecture::RiscV64, _) if cfg!(target_arch = "x86_64") => (
                "riscv64-linux-gnu-gcc",
                Some(QemuExecConfig {
                    emulator: "qemu-riscv64",
                    sysroot: "/usr/riscv64-linux-gnu",
                }),
                false,
                "qemu_riscv64",
            ),
            (arch @ (Architecture::Arm | Architecture::Thumb), _)
                if cfg!(target_arch = "x86_64") =>
            {
                (
                    "arm-linux-gnueabihf-gcc",
                    Some(QemuExecConfig {
                        emulator: "qemu-arm",
                        sysroot: "/usr/arm-linux-gnueabihf",
                    }),
                    arch == Architecture::Thumb,
                    "qemu_arm",
                )
            }
            (Architecture::Mips32, zeus_core::arch::Endian::Big)
                if cfg!(target_arch = "x86_64") =>
            {
                (
                    "mips-linux-gnu-gcc",
                    Some(QemuExecConfig {
                        emulator: "qemu-mips",
                        sysroot: "/usr/mips-linux-gnu",
                    }),
                    false,
                    "qemu_mips",
                )
            }
            (Architecture::Mips32, zeus_core::arch::Endian::Little)
                if cfg!(target_arch = "x86_64") =>
            {
                (
                    "mipsel-linux-gnu-gcc",
                    Some(QemuExecConfig {
                        emulator: "qemu-mipsel",
                        sysroot: "/usr/mipsel-linux-gnu",
                    }),
                    false,
                    "qemu_mipsel",
                )
            }
            (other, _) => {
                return NativeOracleSetup::none(Some(format!("no_native_oracle:{other:?}")));
            }
        };
    if oracle_mode == OracleMode::Qemu && qemu.is_none() {
        return NativeOracleSetup::none(Some(
            "no_native_oracle:qemu_mode_requires_cross_isa_target".into(),
        ));
    }

    if let Some(q) = qemu
        && Command::new(q.emulator)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
    {
        return NativeOracleSetup::none(Some(format!(
            "no_native_oracle:missing_{}",
            q.emulator.replace('-', "_")
        )));
    }

    let Ok(dir) = tempfile::tempdir() else {
        return NativeOracleSetup::none(None);
    };
    let so_path = if matches!(elf_kind, ElfDynKind::Pie { has_df1_pie: true }) {
        let patched = match clear_elf_df1_pie(&analysis.bytes) {
            Ok(b) => b,
            Err(reason) => return NativeOracleSetup::none(Some(reason.into())),
        };
        let pie_copy = dir.path().join("pie_target.so");
        if std::fs::write(&pie_copy, patched).is_err() {
            return NativeOracleSetup::none(Some("no_native_oracle:pie_copy_failed".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&pie_copy, std::fs::Permissions::from_mode(0o755));
        }
        pie_copy
    } else {
        abs_so
    };
    let src_path = dir.path().join("oracle.c");
    let bin_path = dir.path().join("oracle");
    let oracle_src = format!(
        "{NATIVE_ORACLE_C}\n{SANDBOX_HELPERS_C}\n#define HOZ_BUMP_SIZE 1048576ULL\n{C_VECTOR_SEED_HELPERS}\n{C_DL_PHDR_HELPER}\n{C_NATIVE_LIBC_INTERPOSE}\n{NATIVE_ORACLE_MAIN_C}"
    );
    if std::fs::write(&src_path, oracle_src).is_err() {
        return NativeOracleSetup::none(None);
    }
    let mut cmd = Command::new(compiler);
    cmd.args(["-fPIE", "-pie"]);
    cmd.args([
        "-O1",
        "-fno-builtin",
        "-rdynamic",
        src_path.to_str().unwrap_or_default(),
        "-ldl",
        "-o",
        bin_path.to_str().unwrap_or_default(),
    ]);
    let ok = run_command_with_timeout(&mut cmd, dir.path(), "oracle_cc", Duration::from_secs(15))
        .is_ok_and(|o| o.success);
    if !ok {
        // Freestanding clang + ld.lld MIPS O32 fallback when mips*-linux-gnu-gcc is absent.
        if cfg!(target_arch = "x86_64")
            && matches!(analysis.layout.architecture, Architecture::Mips32)
            && let Some(q) = qemu
        {
            let triple = match analysis.layout.endian {
                zeus_core::arch::Endian::Big => "mips-linux-gnu",
                zeus_core::arch::Endian::Little => "mipsel-linux-gnu",
            };
            let has_clang = Command::new("clang")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            let has_lld = Command::new("ld.lld")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if has_clang && has_lld {
                let inc_dir = dir.path().join("mips_inc");
                let _ = std::fs::create_dir_all(&inc_dir);
                if write_mips_freestanding_headers(&inc_dir).is_ok() {
                    let mips_src = format!(
                        "{C_MIPS_FREESTANDING_RT_C}\n{C_VECTOR_SEED_HELPERS}\n{C_MIPS_ORACLE_MAIN_C}"
                    );
                    let mips_c = dir.path().join("mips_oracle.c");
                    let mips_bin = dir.path().join("mips_oracle");
                    if std::fs::write(&mips_c, mips_src).is_ok() {
                        let mut mc = Command::new("clang");
                        mc.args([
                            &format!("--target={triple}"),
                            "-march=mips32r2",
                            "-mabi=32",
                            "-G",
                            "0",
                            "-fno-pic",
                            "-mno-abicalls",
                            "-ffreestanding",
                            "-nostdinc",
                            "-nostdlib",
                            "-static",
                            "-fuse-ld=lld",
                            "-Wl,-e,_start",
                            "-Wl,-Ttext=0x08000000",
                            "-O1",
                            "-isystem",
                            inc_dir.to_str().unwrap_or_default(),
                            mips_c.to_str().unwrap_or_default(),
                            "-o",
                            mips_bin.to_str().unwrap_or_default(),
                        ]);
                        if run_command_with_timeout(
                            &mut mc,
                            dir.path(),
                            "mips_oracle_cc",
                            Duration::from_secs(20),
                        )
                        .is_ok_and(|o| o.success)
                        {
                            let mut probe = Command::new(q.emulator);
                            probe.args([
                                mips_bin.to_str().unwrap_or_default(),
                                so_path.to_str().unwrap_or_default(),
                                "--probe-exec",
                                "1",
                            ]);
                            if run_command_with_timeout(
                                &mut probe,
                                dir.path(),
                                "mips_probe",
                                Duration::from_secs(5),
                            )
                            .is_ok_and(|o| o.success)
                            {
                                return NativeOracleSetup {
                                    _dir: Some(dir),
                                    runner: Some(NativeOracleRunner {
                                        bin_path: mips_bin,
                                        compiler: "clang",
                                        qemu: Some(QemuExecConfig {
                                            emulator: q.emulator,
                                            sysroot: "",
                                        }),
                                        is_static_elf: true,
                                        is_thumb: false,
                                        clang_mips_target: Some(triple),
                                        so_path,
                                        label: label.into(),
                                    }),
                                    note: None,
                                };
                            }
                        }
                    }
                }
            }
        }
        return NativeOracleSetup::none(Some(format!("no_native_oracle:{compiler}_unavailable")));
    }
    if let Some(q) = qemu
        && !Path::new(q.sysroot).is_dir()
    {
        return NativeOracleSetup::none(Some(format!(
            "no_native_oracle:missing_sysroot:{}",
            q.sysroot
        )));
    }
    if is_static_elf {
        let mut probe_cmd = build_runner_cmd(&bin_path, qemu);
        probe_cmd.args([
            so_path.to_str().unwrap_or_default(),
            "--probe-exec",
            if qemu.is_some() { "1" } else { "0" },
        ]);
        match run_command_with_timeout(
            &mut probe_cmd,
            dir.path(),
            "exec_probe",
            Duration::from_secs(5),
        ) {
            Ok(out) if out.success => {}
            Ok(out) => {
                let reason = out
                    .stderr
                    .lines()
                    .find_map(|l| l.strip_prefix("EXEC_LOAD_ERR:"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("exec_load_failed");
                return NativeOracleSetup::none(Some(format!(
                    "no_native_oracle:exec_load_failed:{reason}"
                )));
            }
            Err(_) => {
                return NativeOracleSetup::none(Some(
                    "no_native_oracle:exec_load_failed:probe_error".into(),
                ));
            }
        }
    } else if matches!(elf_kind, ElfDynKind::Pie { .. }) {
        let mut probe_cmd = build_runner_cmd(&bin_path, qemu);
        probe_cmd.args([
            so_path.to_str().unwrap_or_default(),
            "--probe",
            if qemu.is_some() { "1" } else { "0" },
        ]);
        match run_command_with_timeout(
            &mut probe_cmd,
            dir.path(),
            "pie_probe",
            Duration::from_secs(5),
        ) {
            Ok(out) if out.success => {}
            Ok(out) => {
                // Fall back to direct ET_DYN loader with relative relocations (e.g., musl PIE).
                let mut exec_probe = build_runner_cmd(&bin_path, qemu);
                exec_probe.args([
                    so_path.to_str().unwrap_or_default(),
                    "--probe-exec",
                    if qemu.is_some() { "1" } else { "0" },
                ]);
                if run_command_with_timeout(
                    &mut exec_probe,
                    dir.path(),
                    "pie_exec_probe",
                    Duration::from_secs(5),
                )
                .is_ok_and(|o| o.success)
                {
                    is_static_elf = true;
                } else {
                    let reason = out
                        .stderr
                        .lines()
                        .find_map(|l| l.strip_prefix("DLOPEN_ERR:"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("dlopen_failed");
                    return NativeOracleSetup::none(Some(format!(
                        "no_native_oracle:pie_dlopen_failed:{reason}"
                    )));
                }
            }
            Err(_) => {
                return NativeOracleSetup::none(Some(
                    "no_native_oracle:pie_dlopen_failed:probe_error".into(),
                ));
            }
        }
    }
    NativeOracleSetup {
        _dir: Some(dir),
        runner: Some(NativeOracleRunner {
            bin_path,
            compiler,
            qemu,
            is_static_elf,
            is_thumb,
            clang_mips_target: None,
            so_path,
            label: label.into(),
        }),
        note: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn certify_analysis(
    analysis: &Analysis,
    binary_path: Option<&Path>,
    types: Option<&TypeLibrary>,
    location: &str,
    count: usize,
    steps: u64,
    workers: usize,
    unsafe_host_exec: bool,
    oracle_mode: OracleMode,
    max_functions: Option<usize>,
    timeout_ms: u64,
) -> Result<CertifyReport, String> {
    let started = Instant::now();
    let is_all = location.trim().eq_ignore_ascii_case("all");
    let (targets, truncated_from_total, mut budget_reached) = if is_all {
        let cap = max_functions.unwrap_or(DEFAULT_MAX_FUNCTIONS);
        let (vas, total_cands) = select_all_target_vas(analysis, cap);
        let trunc = (total_cands > vas.len()).then_some(total_cands);
        (vas, trunc, trunc.is_some())
    } else {
        let va = resolve_location_va(analysis, location)?;
        (vec![va], None, false)
    };

    let is_wasm = analysis.layout.architecture == Architecture::Wasm;
    let wasm_oracle_res = if is_wasm && oracle_mode != OracleMode::Zir {
        Some(WasmCertifyOracle::from_bytes(&analysis.bytes))
    } else {
        None
    };
    let (wasm_oracle, wasm_note) = match wasm_oracle_res {
        Some(Ok(o)) => (Some(o), None),
        Some(Err(e)) => (None, Some(e)),
        None => (None, None),
    };
    let oracle_setup = if is_wasm {
        NativeOracleSetup::none(wasm_note)
    } else {
        prepare_native_oracle(analysis, binary_path, unsafe_host_exec, oracle_mode)
    };
    let mut oracles_available = Vec::new();
    if wasm_oracle.is_some() {
        oracles_available.push("wasmi".to_owned());
    } else if !is_wasm && !matches!(oracle_mode, OracleMode::Native | OracleMode::Qemu) {
        oracles_available.push("zir_emulator".to_owned());
    }
    if let Some(runner) = &oracle_setup.runner {
        oracles_available.push(runner.label.clone());
    }
    if oracles_available.is_empty() {
        oracles_available.push("none".to_owned());
    }

    let timeout = Duration::from_millis(timeout_ms.clamp(100, 120_000));
    let total_budget = if is_all {
        Duration::from_millis(timeout_ms.saturating_mul(6).clamp(15_000, 180_000))
    } else {
        Duration::from_secs(300)
    };
    let budget_flag = AtomicBool::new(false);

    let pool_threads = workers.min(targets.len().max(1)).max(1);
    let run_one = |&va: &u64| -> Option<CertifyFunctionResult> {
        if is_all && started.elapsed() >= total_budget {
            budget_flag.store(true, Ordering::Relaxed);
            return None;
        }
        if is_wasm {
            return Some(certify_one_wasm_function(
                analysis,
                types,
                va,
                count,
                wasm_oracle.as_ref(),
                oracle_setup.note.as_deref(),
                timeout,
            ));
        }
        Some(certify_one_function(
            analysis,
            types,
            va,
            count,
            steps,
            oracle_mode,
            oracle_setup.runner.as_ref(),
            oracle_setup.note.as_deref(),
            timeout,
        ))
    };
    let results: Vec<Option<CertifyFunctionResult>> = if pool_threads <= 1 {
        targets.iter().map(run_one).collect()
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(pool_threads)
            .build()
            .map_err(|e| e.to_string())?;
        pool.install(|| targets.par_iter().map(run_one).collect())
    };
    let results: Vec<CertifyFunctionResult> = results.into_iter().flatten().collect();
    if budget_flag.load(Ordering::Relaxed) {
        budget_reached = true;
    }

    let mut agrees = 0usize;
    let mut tentative_zir_agrees = 0usize;
    let mut differs = 0usize;
    let mut unchecked = 0usize;
    let mut compile_failed = 0usize;
    for r in &results {
        match r.grade {
            CertifyGrade::Agrees => agrees += 1,
            CertifyGrade::TentativeZirAgrees => tentative_zir_agrees += 1,
            CertifyGrade::Differs => differs += 1,
            CertifyGrade::Unchecked => unchecked += 1,
            CertifyGrade::CompileFailed => compile_failed += 1,
        }
    }
    let self_referential_oracle = !oracles_available
        .iter()
        .any(|o| o != "zir_emulator" && o != "none")
        || (!results.is_empty() && results.iter().all(|r| r.self_referential_oracle));

    Ok(CertifyReport {
        total: results.len(),
        agrees,
        tentative_zir_agrees,
        differs,
        unchecked,
        compile_failed,
        oracles_available,
        self_referential_oracle,
        truncated_from_total,
        budget_reached,
        elapsed_ms: started.elapsed().as_millis() as u64,
        functions: results,
    })
}

pub(crate) fn resolve_location_va(analysis: &Analysis, location: &str) -> Result<u64, String> {
    let trimmed = location.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| format!("Invalid hexadecimal address '{trimmed}'."));
    }
    if trimmed.chars().all(|c| c.is_ascii_digit())
        && let Ok(val) = trimmed.parse::<u64>()
    {
        return Ok(val);
    }
    if let Some(rest) = trimmed.strip_prefix("sub_")
        && let Ok(val) = u64::from_str_radix(rest, 16)
    {
        return Ok(val);
    }
    if let Some(f) = analysis.functions.iter().find(|f| f.name == trimmed) {
        return Ok(f.start);
    }
    for sym in &analysis.layout.symbols {
        if sym.name == trimmed
            && let Some(va) = sym.address
        {
            return Ok(va);
        }
    }
    Err(format!("Could not resolve location '{trimmed}'."))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParamKind {
    Int,
    Ptr,
    FnPtr,
    Float32,
    Float64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReturnKind {
    Void,
    Int,
    Ptr,
    Float32,
    Float64,
}

#[derive(Clone, Debug)]
struct ParsedSignature {
    ret_ty: String,
    fn_sym: String,
    params: Vec<String>,
    param_is_ptr: Vec<bool>,
    param_kinds: Vec<ParamKind>,
    ret_is_ptr: bool,
    ret_kind: ReturnKind,
    ret_bits: u8,
    has_float: bool,
}

fn strip_c_comments_and_pp(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i] as char;
                out.push(ch);
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                i += 1;
                if ch == '"' {
                    break;
                }
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_c_signature(c_source: &str) -> Option<ParsedSignature> {
    let clean = strip_c_comments_and_pp(c_source);
    let mut rest = clean.as_str();
    loop {
        let trimmed = rest.trim_start();
        if trimmed.starts_with("static inline ") {
            let brace = trimmed.find('{')?;
            let mut depth = 0usize;
            let mut end_brace = None;
            for (rel, ch) in trimmed[brace..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end_brace = Some(brace + rel);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let eb = end_brace?;
            rest = &trimmed[eb + 1..];
            continue;
        }
        if !(trimmed.starts_with("struct ")
            || trimmed.starts_with("typedef struct ")
            || trimmed.starts_with("union ")
            || trimmed.starts_with("typedef union "))
        {
            rest = trimmed;
            break;
        }
        // Only skip block-form type definitions ending in `};`, not `struct Foo *fn(...)`.
        let brace = trimmed.find('{')?;
        let paren = trimmed.find('(').unwrap_or(usize::MAX);
        if paren < brace {
            rest = trimmed;
            break;
        }
        let mut depth = 0usize;
        let mut end_brace = None;
        for (rel, ch) in trimmed[brace..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_brace = Some(brace + rel);
                        break;
                    }
                }
                _ => {}
            }
        }
        let eb = end_brace?;
        let semi = trimmed[eb..].find(';')?;
        rest = &trimmed[eb + semi + 1..];
    }

    // Find the opening `{` of the first function definition body (not static array initializers).
    let mut idx = 0usize;
    let bytes = rest.as_bytes();
    let mut body_open = None;
    let mut stmt_start = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b';' {
            stmt_start = idx + 1;
        } else if bytes[idx] == b'{' {
            let hdr = rest[stmt_start..idx].trim();
            if !hdr.contains('=') && hdr.contains('(') && hdr.ends_with(')') {
                body_open = Some((stmt_start, idx));
                break;
            }
            // Skip braced initializer (e.g. static const table = { ... };)
            let mut d = 0usize;
            while idx < bytes.len() {
                if bytes[idx] == b'{' {
                    d += 1;
                } else if bytes[idx] == b'}' {
                    d -= 1;
                    if d == 0 {
                        break;
                    }
                }
                idx += 1;
            }
        }
        idx += 1;
    }
    let (h_start, h_end) = body_open?;
    let header = rest[h_start..h_end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let lparen = header.rfind('(')?;
    let rparen = header.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let before = header[..lparen].trim();
    let plist = header[lparen + 1..rparen].trim();

    let fn_start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |p| p + 1);
    let fn_sym = before[fn_start..].trim().to_owned();
    let mut ret_ty = before[..fn_start].trim().to_owned();
    if fn_sym.is_empty() || ret_ty.is_empty() || ret_ty == "function" {
        return None;
    }
    if (ret_ty.contains("struct ") || ret_ty.contains("union ")) && ret_ty.contains('*') {
        ret_ty = "void *".into();
    }

    let mut params = Vec::new();
    let mut param_is_ptr = Vec::new();
    let mut param_kinds = Vec::new();
    if !plist.is_empty() && plist != "void" {
        for raw_p in plist.split(',') {
            let p = raw_p.trim();
            if p == "..." || p.is_empty() {
                continue;
            }
            let is_fn_ptr = p.contains("(*") || p.starts_with("fn_ptr_t");
            let is_ptr = p.contains('*') && !is_fn_ptr;
            let ty = normalize_param_type(p);
            let kind = if is_fn_ptr {
                ParamKind::FnPtr
            } else if is_ptr {
                ParamKind::Ptr
            } else {
                match ty.split_whitespace().last() {
                    Some("float") => ParamKind::Float32,
                    Some("double") => ParamKind::Float64,
                    _ => ParamKind::Int,
                }
            };
            params.push(ty);
            param_is_ptr.push(is_ptr);
            param_kinds.push(kind);
        }
    }

    let ret_is_ptr = ret_ty.contains('*');
    let ret_last = ret_ty.split_whitespace().last();
    let ret_kind = if ret_ty == "void" {
        ReturnKind::Void
    } else if ret_is_ptr {
        ReturnKind::Ptr
    } else if ret_last == Some("float") {
        ReturnKind::Float32
    } else if ret_last == Some("double") {
        ReturnKind::Float64
    } else {
        ReturnKind::Int
    };
    let ret_bits = match ret_kind {
        ReturnKind::Void => 0,
        ReturnKind::Ptr | ReturnKind::Float64 => 64,
        ReturnKind::Float32 => 32,
        ReturnKind::Int => {
            if ret_ty.contains("64")
                || ret_ty.contains("long")
                || ret_ty.contains("uintptr")
                || ret_ty.contains("size_t")
            {
                64
            } else if ret_ty.contains("16") || ret_ty.contains("short") {
                16
            } else if ret_ty.contains("8")
                || ret_ty.contains("char")
                || ret_ty == "bool"
                || ret_ty == "_Bool"
            {
                8
            } else {
                32
            }
        }
    };
    let has_float = matches!(ret_kind, ReturnKind::Float32 | ReturnKind::Float64)
        || param_kinds
            .iter()
            .any(|k| matches!(k, ParamKind::Float32 | ParamKind::Float64));

    Some(ParsedSignature {
        ret_ty,
        fn_sym,
        params,
        param_is_ptr,
        param_kinds,
        ret_is_ptr,
        ret_kind,
        ret_bits,
        has_float,
    })
}

fn normalize_param_type(param: &str) -> String {
    let trimmed = param.trim();
    if trimmed.contains("(*") {
        return "fn_ptr_t".into();
    }
    let stripped = if let Some(star_pos) = trimmed.rfind('*') {
        trimmed[..=star_pos].trim()
    } else {
        let mut parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() > 1 {
            parts.pop();
        }
        return parts.join(" ");
    };
    if stripped.contains("struct ") || stripped.contains("union ") {
        "void *".into()
    } else {
        stripped.to_owned()
    }
}

fn mask_for_bits(bits: u8, val: u64) -> u64 {
    match bits {
        0 => 0,
        8 => val & 0xff,
        16 => val & 0xffff,
        32 => val & 0xffff_ffff,
        _ => val,
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn fnv1a_64_step(buf: &[u8], mut acc: u64) -> u64 {
    for &b in buf {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    acc
}

fn rust_seed_buf(k: usize, slot: usize, is_str: bool) -> [u8; PTR_BUF_LEN] {
    let mut out = [0u8; PTR_BUF_LEN];
    if !is_str {
        if k == 0 {
            return out;
        }
        for i in 0..32 {
            out[i * 8] = ((k * 5 + slot * 3 + i) & 15) as u8;
        }
        return out;
    }
    const SEED_LEN: usize = 256;
    match k {
        0 => {}
        1 => {
            out[0] = b'a' + ((slot % 26) as u8);
            out[1] = 0;
        }
        2 => {
            let len = (32 + slot * 4).min(SEED_LEN - 1);
            for (i, item) in out.iter_mut().enumerate().take(len) {
                *item = 0x20 + (((i + slot * 7) % 95) as u8);
            }
            out[len] = 0;
        }
        3 => {
            for (i, item) in out.iter_mut().take(SEED_LEN).enumerate() {
                *item = ((i + slot * 17) & 0xff) as u8;
            }
        }
        4 => {
            let hi = if (slot & 1) != 0 { 0xAAu8 } else { 0xFFu8 };
            let lo = if (slot & 1) != 0 { 0x55u8 } else { 0x00u8 };
            for (i, item) in out.iter_mut().take(SEED_LEN).enumerate() {
                *item = if (i & 1) != 0 { lo } else { hi };
            }
        }
        5 => {
            let words: [i32; 8] = [0, 1, -1, 0x7fff, -0x8000, 0x7fff_ffff, i32::MIN, 0x100];
            for i in 0..8 {
                let v = words[(i + slot) & 7];
                out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        6 => {
            let len = (15 + slot).min(SEED_LEN - 1);
            for (i, item) in out.iter_mut().enumerate().take(len) {
                *item = b'A' + (((i + slot) % 26) as u8);
            }
            out[len] = 0;
        }
        _ => {
            let mut st = 0x517c_c1b7_2722_0a95u64
                ^ (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ (slot as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            for chunk in out[..SEED_LEN].as_chunks_mut::<8>().0 {
                let r = splitmix64(&mut st);
                chunk.copy_from_slice(&r.to_le_bytes());
            }
            if (k & 1) != 0 {
                let nul_pos = (k * 7 + slot * 5) % 64;
                for item in &mut out[..nul_pos] {
                    *item = b'0' + (*item % 75);
                }
                out[nul_pos] = 0;
            }
        }
    }
    out
}

fn rust_seed_scalar(k: usize, slot: usize, has_ptrs: bool) -> u64 {
    const SMALL: [u64; 20] = [
        0, 1, 2, 3, 4, 7, 8, 12, 16, 20, 24, 32, 48, 64, 15, 31, 63, 5, 9, 13,
    ];
    const WIDE: [u64; 22] = [
        0,
        1,
        2,
        3,
        7,
        15,
        16,
        31,
        32,
        63,
        64,
        127,
        128,
        255,
        0x7fff,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_ffff,
    ];
    if has_ptrs {
        if k < 20 {
            return SMALL[(k + slot * 3) % 20];
        }
        return ((k * 13 + slot * 5) % 64) as u64;
    }
    if k < 22 && slot == 0 {
        return WIDE[k];
    }
    let mut st = 0x243f_6a88_85a3_08d3u64
        ^ (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (slot as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
    splitmix64(&mut st)
}

fn canon_f32_bits(bits: u32) -> u32 {
    if (bits & 0x7f80_0000) == 0x7f80_0000 && (bits & 0x007f_ffff) != 0 {
        0x7fc0_0000
    } else {
        bits
    }
}

fn canon_f64_bits(bits: u64) -> u64 {
    if (bits & 0x7ff0_0000_0000_0000) == 0x7ff0_0000_0000_0000
        && (bits & 0x000f_ffff_ffff_ffff) != 0
    {
        0x7ff8_0000_0000_0000
    } else {
        bits
    }
}

fn rust_seed_f64_val(k: usize, slot: usize) -> f64 {
    const TBL: [f64; 16] = [
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -3.5, 42.25, -1024.125, 0.000125, -0.000125, 10000.5,
        -10000.5, 0.125, 3.1415925,
    ];
    if k < 8 {
        return TBL[(k + slot * 3) & 15];
    }
    let mut st = 0x6a09_e667_f3bc_c909u64
        ^ (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (slot as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let r = splitmix64(&mut st);
    let mag = ((r & 0xffff) as i32) - 32768;
    f64::from(mag) * 0.0625
}

fn rust_seed_f32_bits(k: usize, slot: usize) -> u32 {
    let v = rust_seed_f64_val(k, slot) as f32;
    canon_f32_bits(v.to_bits())
}

fn rust_seed_f64_bits(k: usize, slot: usize) -> u64 {
    let v = rust_seed_f64_val(k, slot);
    canon_f64_bits(v.to_bits())
}

#[derive(Clone, Copy, Debug)]
enum VecRun {
    Ok { ret: u64, buf_hash: u64 },
    Trap,
}

fn parse_runner_stdout(stdout: &str, count: usize) -> Vec<Option<VecRun>> {
    let mut out = vec![None; count];
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        let Some(idx_s) = parts.next() else {
            continue;
        };
        let Ok(idx) = idx_s.parse::<usize>() else {
            continue;
        };
        if idx >= count {
            continue;
        }
        if tag == "TRAP" {
            out[idx] = Some(VecRun::Trap);
        } else if tag == "OK"
            && let (Some(r_s), Some(h_s)) = (parts.next(), parts.next())
            && let (Ok(ret), Ok(buf_hash)) =
                (u64::from_str_radix(r_s, 16), u64::from_str_radix(h_s, 16))
        {
            out[idx] = Some(VecRun::Ok { ret, buf_hash });
        }
    }
    out
}

fn extract_primary_compiler_error(stderr: &str) -> String {
    let strip_tmp_prefix = |line: &str| -> String {
        for needle in ["cand.c:", "driver.c:"] {
            if let Some(pos) = line.find(needle) {
                return line[pos..].to_owned();
            }
        }
        line.to_owned()
    };
    let mut error_lines = Vec::new();
    let mut fallback_lines = Vec::new();
    for raw in stderr.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clean = strip_tmp_prefix(trimmed);
        if clean.contains("error:")
            || clean.contains("fatal error:")
            || clean.contains("undefined reference to")
        {
            error_lines.push(clean);
            if error_lines.len() >= 3 {
                break;
            }
        } else if !clean.contains("In function '") && !clean.contains("In function \"") {
            fallback_lines.push(clean);
        }
    }
    let chosen = if !error_lines.is_empty() {
        error_lines.join(" | ")
    } else if !fallback_lines.is_empty() {
        fallback_lines
            .into_iter()
            .take(3)
            .collect::<Vec<_>>()
            .join(" | ")
    } else {
        stderr.trim().to_owned()
    };
    chosen.chars().take(400).collect()
}

#[derive(Clone, Copy, Debug)]
struct PtrEdge {
    parent_slot: u8,
    offset: u16,
    child_slot: u8,
}

#[derive(Clone, Debug, Default)]
struct PointerGraph {
    edges: Vec<PtrEdge>,
    active_slots: u32,
    null_root_mask: u32,
    str_slot_mask: u32,
    nonzero_scalar_mask: u32,
    fixed_scalars: Vec<(u8, u64)>,
    pos_i32_fields: Vec<(u8, u16)>,
}

impl PointerGraph {
    fn edge_spec(&self) -> String {
        let mut s = String::new();
        for (i, e) in self.edges.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(s, "{}:{}:{}", e.parent_slot, e.offset, e.child_slot);
        }
        s
    }

    fn precond_spec(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        for &(p, val) in &self.fixed_scalars {
            parts.push(format!("s:{p}={val}"));
        }
        for &(ps, off) in &self.pos_i32_fields {
            parts.push(format!("f:{ps}:{off}=1"));
        }
        parts.join(",")
    }

    fn normalize_ptr(&self, addr: u64, arena_base: u64, bump_base: u64) -> u64 {
        let arena_end = arena_base.saturating_add(ARENA_BYTES as u64);
        if addr >= arena_base && addr < arena_end {
            return NORM_PTR_TAG | (addr - arena_base);
        }
        if bump_base != 0 && addr >= bump_base && addr < bump_base.saturating_add(BUMP_LEN) {
            return NORM_HEAP_TAG | (addr - bump_base);
        }
        addr
    }
}

fn parse_hex_u16_after(s: &str, prefix: &str) -> Option<u16> {
    let pos = s.find(prefix)?;
    let rest = &s[pos + prefix.len()..];
    let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if hex_len == 0 {
        return None;
    }
    u16::from_str_radix(&rest[..hex_len], 16).ok()
}

fn elem_size_from_c_type(ty: &str) -> u64 {
    if ty.contains("**") || ty.contains("64") || ty.contains("long") || ty.contains("double") {
        8
    } else if ty.contains("32") || ty.contains("int") || ty.contains("float") {
        4
    } else if ty.contains("16") || ty.contains("short") {
        2
    } else {
        1
    }
}

fn find_pat(haystack: &str, buf: &mut String, a: &str, b: &str, c: &str) -> Option<usize> {
    buf.clear();
    buf.push_str(a);
    buf.push_str(b);
    buf.push_str(c);
    haystack.find(buf.as_str())
}

fn promote_ptr_like_int_params(c_body: &str, sig: &mut ParsedSignature) {
    let mut pat = String::new();
    let Some(hdr_open) = find_pat(c_body, &mut pat, &sig.fn_sym, "(", "") else {
        return;
    };
    let Some(hdr_close) = c_body[hdr_open..].find(')') else {
        return;
    };
    let plist = &c_body[hdr_open + sig.fn_sym.len() + 1..hdr_open + hdr_close];
    for (p, raw_p) in plist.split(',').enumerate().take(MAX_CERTIFY_ARITY) {
        if p >= sig.params.len() || sig.param_is_ptr[p] || sig.param_kinds[p] != ParamKind::Int {
            continue;
        }
        let pname_len = raw_p
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if pname_len == 0 {
            continue;
        }
        let pname = &raw_p[raw_p.len() - pname_len..];
        if find_pat(c_body, &mut pat, "*)", pname, "").is_some()
            || find_pat(c_body, &mut pat, "*)(", pname, ")").is_some()
            || find_pat(c_body, &mut pat, "* )", pname, "").is_some()
        {
            sig.param_is_ptr[p] = true;
            sig.param_kinds[p] = ParamKind::Ptr;
        }
    }
}

fn split_c_field_stmt_base(st: &str) -> (&str, &str) {
    let trimmed = st.trim();
    let mut rest = trimmed;
    while let Some(r) = rest
        .strip_prefix("const ")
        .or_else(|| rest.strip_prefix("volatile "))
        .or_else(|| rest.strip_prefix("restrict "))
    {
        rest = r.trim_start();
    }
    let first_comma = rest.find(',').unwrap_or(rest.len());
    let first_part = rest[..first_comma].trim();
    if let Some(r) = first_part
        .strip_prefix("struct ")
        .or_else(|| first_part.strip_prefix("union "))
    {
        let r = r.trim_start();
        let nlen = r
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let base = &first_part[..first_part.len() - r.len() + nlen];
        let decl = r[nlen..].trim_start();
        return (base.trim(), decl);
    }
    // Peel multi-word integer qualifiers (unsigned/signed/long/short) if followed by another type keyword.
    let mut end = 0usize;
    let mut cur = first_part;
    while !cur.is_empty() {
        let tok_len = cur
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if tok_len == 0 {
            break;
        }
        let tok = &cur[..tok_len];
        let is_multi_word_ty = matches!(tok, "unsigned" | "signed" | "long" | "short");
        let after = cur[tok_len..].trim_start();
        end = first_part.len() - cur.len() + tok_len;
        if is_multi_word_ty {
            let next_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let next_tok = &after[..next_len];
            if matches!(
                next_tok,
                "char" | "short" | "int" | "long" | "double" | "unsigned" | "signed"
            ) {
                cur = after;
                continue;
            }
        }
        break;
    }
    if end == 0 {
        ("", first_part)
    } else {
        (first_part[..end].trim(), first_part[end..].trim_start())
    }
}

fn c_field_size_align(base_ty: &str, is_ptr: bool, ptr_bytes: u64) -> Option<(u64, u64)> {
    if is_ptr {
        return Some((ptr_bytes, ptr_bytes));
    }
    match base_ty {
        "uint8_t" | "int8_t" | "char" | "unsigned char" | "signed char" | "bool" | "_Bool" => {
            Some((1, 1))
        }
        "uint16_t" | "int16_t" | "short" | "unsigned short" | "signed short" => Some((2, 2)),
        "uint32_t" | "int32_t" | "int" | "unsigned int" | "signed int" | "unsigned" | "float" => {
            Some((4, 4))
        }
        "uintptr_t" | "intptr_t" | "size_t" | "ssize_t" | "long" | "unsigned long" => {
            Some((ptr_bytes, ptr_bytes))
        }
        "uint64_t" | "int64_t" | "long long" | "unsigned long long" | "double" => {
            Some((8, ptr_bytes.min(8)))
        }
        _ => None,
    }
}

fn parse_c_decl_array_len(decl: &str) -> Option<u64> {
    let mut total = 1u64;
    let mut rest = decl;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let close = after.find(']')?;
        let idx = after[..close].trim();
        let n = if let Some(hex) = idx.strip_prefix("0x").or_else(|| idx.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else {
            idx.parse::<u64>().ok()?
        };
        total = total.checked_mul(n)?;
        rest = &after[close + 1..];
    }
    Some(total)
}

#[cfg(test)]
fn extract_pointer_graph(
    c_body: &str,
    sig: &ParsedSignature,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
) -> PointerGraph {
    extract_pointer_graph_with_analysis(c_body, sig, types, ptr_bytes, None)
}

fn is_known_noreturn_name(analysis: Option<&Analysis>, name: &str) -> bool {
    if matches!(
        name,
        "abort"
            | "exit"
            | "_exit"
            | "_Exit"
            | "__assert_fail"
            | "__stack_chk_fail"
            | "__stack_chk_fail_local"
            | "__chk_fail"
            | "_gpgrt_log_assert"
            | "gpgrt_log_assert"
            | "gpgrt_log_fatal"
            | "gpgrt_log_bug"
            | "longjmp"
            | "_longjmp"
            | "siglongjmp"
    ) {
        return true;
    }
    if zeus_types::TypeLibrary::default()
        .get_function_with_builtins(name)
        .is_some_and(|sig| sig.noreturn)
    {
        return true;
    }
    if let Some(a) = analysis {
        return resolve_symbol_vas(a, name).into_iter().any(|va| {
            a.noreturn_functions.contains(&va)
                || zeus_decompiler::interproc::compute_subgraph_summaries(a, va, 4)
                    .get(&va)
                    .is_some_and(|s| s.noreturn)
        });
    }
    false
}

fn parse_small_c_uint(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()
    } else {
        None
    }
}

fn extract_pointer_graph_with_analysis(
    c_body: &str,
    sig: &ParsedSignature,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
    analysis: Option<&Analysis>,
) -> PointerGraph {
    let mut graph = PointerGraph::default();
    for (p, &is_ptr) in sig.param_is_ptr.iter().enumerate().take(MAX_CERTIFY_ARITY) {
        if is_ptr {
            graph.active_slots |= 1u32 << p;
        }
    }

    // 1. Parse `struct <Name> { ... };` field definitions in `c_body`.
    let mut struct_ptr_fields: BTreeMap<String, Vec<(u16, Option<String>)>> = BTreeMap::new();
    let mut struct_fnptr_fields: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    let mut struct_u64_fields: BTreeMap<String, Vec<(u16, String)>> = BTreeMap::new();
    let mut rest = c_body;
    while let Some(pos) = rest.find("struct ") {
        let after = &rest[pos + 7..];
        let name_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if name_len == 0 {
            rest = after;
            continue;
        }
        let sname = &after[..name_len];
        let after_name = after[name_len..].trim_start();
        if !after_name.starts_with('{') {
            rest = after_name;
            continue;
        }
        let Some(end_brace) = after_name.find("};") else {
            break;
        };
        let body = &after_name[1..end_brace];
        let mut fields = Vec::new();
        let mut fn_fields = Vec::new();
        let mut u64_fields: Vec<(u16, String)> = Vec::new();
        let mut cur_off: Option<u64> = Some(0);
        for stmt in body.split(';') {
            let st = stmt.trim();
            if st.is_empty() {
                continue;
            }
            if st.contains("(*") {
                for decl in st.split(',') {
                    let d = decl.trim();
                    if let Some(off) = parse_hex_u16_after(d, "field_")
                        && (off % 8 == 0)
                        && (off as usize) + 8 <= PTR_BUF_LEN
                    {
                        fn_fields.push(off);
                        cur_off = Some(u64::from(off));
                    }
                    if let Some(co) = cur_off {
                        let aligned = (co + ptr_bytes - 1) & !(ptr_bytes - 1);
                        cur_off = aligned.checked_add(ptr_bytes);
                    }
                }
                continue;
            }
            let (base_ty, first_decl) = split_c_field_stmt_base(st);
            let is_u64_base = matches!(
                base_ty,
                "uint64_t" | "int64_t" | "uintptr_t" | "intptr_t" | "size_t"
            );
            let target_struct = st.strip_prefix("struct ").and_then(|s| {
                let len = s
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                (len > 0).then(|| s[..len].to_owned())
            });
            for (di, decl) in st.split(',').enumerate() {
                let d = if di == 0 { first_decl } else { decl.trim() };
                let is_ptr = d.contains('*');
                let arr_len = parse_c_decl_array_len(d);
                let fname = d
                    .trim_start_matches(['*', ' ', '\t'])
                    .split('[')
                    .next()
                    .unwrap_or("")
                    .trim();
                let explicit_off = parse_hex_u16_after(d, "field_");
                if let Some(off) = explicit_off {
                    cur_off = Some(u64::from(off));
                }
                let size_align = c_field_size_align(base_ty, is_ptr, ptr_bytes);
                let elem_off = explicit_off.map(u64::from).or_else(|| {
                    let (co, (_, align)) = (cur_off?, size_align?);
                    Some((co + align - 1) & !(align - 1))
                });
                if is_u64_base
                    && !is_ptr
                    && !d.contains('[')
                    && !fname.is_empty()
                    && !fname.starts_with("pad_")
                    && let Some(eo) = elem_off
                    && (eo % 8 == 0)
                    && (eo as usize) + 8 <= PTR_BUF_LEN
                {
                    u64_fields.push((eo as u16, fname.to_owned()));
                }
                if (d.contains('*') || (st.contains('*') && !d.contains("pad_")))
                    && let Some(off) = explicit_off
                    && (off as usize) + 8 <= PTR_BUF_LEN
                {
                    fields.push((off, target_struct.clone()));
                }
                if let (Some(eo), Some((sz, _)), Some(len)) = (elem_off, size_align, arr_len) {
                    cur_off = sz.checked_mul(len).and_then(|bytes| eo.checked_add(bytes));
                } else {
                    cur_off = None;
                }
            }
        }
        if !fields.is_empty() {
            struct_ptr_fields.insert(sname.to_owned(), fields);
        }
        if !fn_fields.is_empty() {
            struct_fnptr_fields.insert(sname.to_owned(), fn_fields);
        }
        if !u64_fields.is_empty() {
            struct_u64_fields.insert(sname.to_owned(), u64_fields);
        }
        rest = &after_name[end_brace + 2..];
    }

    let mut pat = String::with_capacity(64);
    // 2. Map root parameter `p` -> `struct <Name>` from signature header and `TypeLibrary`.
    let mut param_structs: BTreeMap<usize, String> = BTreeMap::new();
    let hdr_opt = find_pat(c_body, &mut pat, &sig.fn_sym, "(", "")
        .and_then(|o| c_body[o..].find(')').map(|c| (o, o + c)));
    if let Some((hdr_open, hdr_end)) = hdr_opt {
        let plist = &c_body[hdr_open + sig.fn_sym.len() + 1..hdr_end];
        for (p, raw_p) in plist.split(',').enumerate().take(MAX_CERTIFY_ARITY) {
            let trimmed = raw_p.trim();
            if let Some(st_pos) = trimmed.find("struct ") {
                let after = &trimmed[st_pos + 7..];
                let len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if len > 0 {
                    let sname = after[..len].to_owned();
                    param_structs.insert(p, sname.clone());
                    if !struct_ptr_fields.contains_key(&sname)
                        && let Some(lib) = types
                        && let Some(def) = lib.definitions.get(&sname)
                        && let TypeKind::Struct { fields, .. } = def
                        && let Ok(layout) =
                            compute_layout(&TypeKind::Named(sname.clone()), lib, ptr_bytes)
                    {
                        let mut ptrs = Vec::new();
                        for (sf, fl) in fields.iter().zip(layout.fields.iter()) {
                            if let TypeKind::Pointer(pointee) = &sf.ty
                                && let Ok(off) = u16::try_from(fl.offset)
                                && (off as usize) + 8 <= PTR_BUF_LEN
                            {
                                let child = match pointee.as_ref() {
                                    TypeKind::Named(cn) => Some(cn.clone()),
                                    _ => None,
                                };
                                ptrs.push((off, child));
                            }
                        }
                        if !ptrs.is_empty() {
                            struct_ptr_fields.insert(sname, ptrs);
                        }
                    }
                }
            }
        }
    }

    // 3. Collect per-root pointer field offsets + child struct casts + null-root checks.
    let fn_body = hdr_opt
        .and_then(|(o, _)| c_body[o..].find('{').map(|b| &c_body[o + b..]))
        .unwrap_or(c_body);
    let mut param_raw_names: Vec<Option<String>> = vec![None; MAX_CERTIFY_ARITY];
    if let Some((hdr_open, hdr_end)) = hdr_opt {
        let plist = &c_body[hdr_open + sig.fn_sym.len() + 1..hdr_end];
        for (p, raw_p) in plist.split(',').enumerate().take(MAX_CERTIFY_ARITY) {
            let nlen = raw_p
                .bytes()
                .rev()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if nlen > 0 {
                let pname = &raw_p[raw_p.len() - nlen..];
                param_raw_names[p] = Some(pname.to_owned());
                if !param_structs.contains_key(&p)
                    && let Some(cp) = find_pat(c_body, &mut pat, "*)", pname, "")
                {
                    let stmt_start = c_body[..cp]
                        .rfind([';', '\n', '{', '='])
                        .map_or(0, |i| i + 1);
                    let win = &c_body[stmt_start.max(cp.saturating_sub(80))..cp];
                    if let Some(sp) = win.rfind("struct ") {
                        let cs = &win[sp + 7..];
                        let clen = cs
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            .count();
                        if clen > 0 {
                            param_structs.insert(p, cs[..clen].to_owned());
                        }
                    }
                }
            }
        }
    }
    let mut root_fields: [Vec<(u16, Option<String>)>; MAX_CERTIFY_ARITY] = Default::default();
    let mut root_str_child_offs: [BTreeSet<u16>; MAX_CERTIFY_ARITY] = Default::default();
    let mut root_zero_child_offs: [BTreeSet<u16>; MAX_CERTIFY_ARITY] = Default::default();
    let mut default_arg_name = String::new();
    for (p, raw_name) in param_raw_names
        .iter()
        .enumerate()
        .take(sig.params.len().min(MAX_CERTIFY_ARITY))
    {
        let arg_pat = match raw_name.as_deref() {
            Some(s) => s,
            None => {
                default_arg_name.clear();
                let _ = write!(default_arg_name, "arg{p}");
                &default_arg_name
            }
        };
        if !sig.param_is_ptr[p] {
            if sig.param_kinds[p] == ParamKind::Int {
                // Non-zero divisor seeding: `% arg` or `/ arg` without an explicit zero guard.
                let has_zero_guard = find_pat(fn_body, &mut pat, "", arg_pat, " == 0").is_some()
                    || find_pat(fn_body, &mut pat, "", arg_pat, " != 0").is_some()
                    || find_pat(fn_body, &mut pat, "!", arg_pat, ")").is_some();
                if !has_zero_guard {
                    for op in ["% ", "/ ", "%(", "/("] {
                        let mut sc = fn_body;
                        while let Some(pos) = find_pat(sc, &mut pat, op, arg_pat, "") {
                            let after = &sc[pos + pat.len()..];
                            let next_ch = after.bytes().next();
                            if !next_ch.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
                                graph.nonzero_scalar_mask |= 1u32 << p;
                                break;
                            }
                            sc = after;
                        }
                        if (graph.nonzero_scalar_mask >> p) & 1 != 0 {
                            break;
                        }
                    }
                }
                // Scalar assert-guard precondition: `if (arg != CONST) noreturn_fn(...);`
                let guard_pat = format!("if ({arg_pat} != ");
                let guard_pat2 = format!("if (({arg_pat} != ");
                for gp in [guard_pat.as_str(), guard_pat2.as_str()] {
                    if let Some(pos) = fn_body.find(gp) {
                        let rest = &fn_body[pos + gp.len()..];
                        if let Some(rp) = rest.find(')') {
                            let rhs = rest[..rp].trim();
                            if let Some(val) = parse_small_c_uint(rhs)
                                && val <= 16
                            {
                                let after_rp =
                                    rest[rp + 1..].trim_start_matches([')', ' ', '\t', '{']);
                                let clen = after_rp
                                    .bytes()
                                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                    .count();
                                if clen > 0
                                    && after_rp[clen..].trim_start().starts_with('(')
                                    && is_known_noreturn_name(analysis, &after_rp[..clen])
                                {
                                    graph.fixed_scalars.push((p as u8, val));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        let first_check = [
            ("", arg_pat, " == 0"),
            ("", arg_pat, " != 0"),
            ("!", arg_pat, ")"),
            ("!", arg_pat, " "),
            ("", arg_pat, " == NULL"),
            ("", arg_pat, " != NULL"),
        ]
        .into_iter()
        .filter_map(|(a, b, c)| find_pat(fn_body, &mut pat, a, b, c))
        .min();
        let first_deref = [("", arg_pat, "->"), ("*", arg_pat, ""), ("", arg_pat, "[")]
            .into_iter()
            .filter_map(|(a, b, c)| find_pat(fn_body, &mut pat, a, b, c))
            .min();
        if first_check.is_some_and(|chk| first_deref.is_none_or(|drf| chk < drf)) {
            graph.null_root_mask |= 1u32 << p;
        }
        if let Some(sname) = param_structs.get(&p)
            && let Some(fields) = struct_ptr_fields.get(sname)
        {
            root_fields[p].extend(fields.iter().cloned());
        }
        // Scan `(struct S *)(arg{p}->field_XX)` and `(type *)(arg{p}->field_XX + ...)` casts.
        let mut scan = c_body;
        while let Some(pos) = find_pat(scan, &mut pat, arg_pat, "->field_", "") {
            let prefix = &scan[..pos];
            let after_field = &scan[pos + pat.len()..];
            let hlen = after_field
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hlen > 0
                && let Ok(off) = u16::from_str_radix(&after_field[..hlen], 16)
                && (off as usize) + 8 <= PTR_BUF_LEN
            {
                let mut child_st = None;
                let stmt_start = prefix.rfind([';', '\n', '{', '=']).map_or(0, |i| i + 1);
                let win_start = stmt_start.max(prefix.len().saturating_sub(80));
                let win = &prefix[win_start..];
                if let Some(sp) = win.rfind("struct ") {
                    let cs = &win[sp + 7..];
                    let clen = cs
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if clen > 0 && win[sp + 7 + clen..].contains('*') {
                        child_st = Some(cs[..clen].to_owned());
                    }
                }
                let post_tok = after_field[hlen..].trim_start();
                let ptr_arith_cast =
                    post_tok.starts_with('+') && (win.contains("*)(") || win.ends_with("*("));
                let rhs_ptr_arith_cast = win.trim_end().ends_with('+') && {
                    let prev_paren = prefix.rfind("*)(");
                    prev_paren.is_some_and(|pp| {
                        let between = &prefix[pp + 3..];
                        let opens = between.bytes().filter(|&b| b == b'(').count();
                        let closes = between.bytes().filter(|&b| b == b')').count();
                        opens >= closes
                    })
                };
                if let Some(existing) = root_fields[p].iter_mut().find(|(o, _)| *o == off) {
                    if existing.1.is_none() && child_st.is_some() {
                        existing.1 = child_st;
                    }
                } else if child_st.is_some()
                    || ptr_arith_cast
                    || rhs_ptr_arith_cast
                    || win.ends_with("*(")
                    || win.ends_with("*)((")
                    || win.ends_with("* )(")
                {
                    root_fields[p].push((off, child_st));
                }
            }
            scan = after_field;
        }
        // Scan `arg{p}[N]` cast to pointer (e.g. `(uint8_t *)(arg0[52])`).
        let elem_sz = elem_size_from_c_type(&sig.params[p]);
        let mut scan_i = c_body;
        while let Some(pos) = find_pat(scan_i, &mut pat, arg_pat, "[", "") {
            let prefix = &scan_i[..pos];
            let after = &scan_i[pos + pat.len()..];
            if elem_sz == 8
                && let Some(close) = after.find(']')
            {
                let idx_s = after[..close].trim();
                let idx_val = if let Some(hex) = idx_s
                    .strip_prefix("0x")
                    .or_else(|| idx_s.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    idx_s.parse::<u64>().ok()
                };
                if let Some(iv) = idx_val
                    && let Some(off) = u16::try_from(iv.saturating_mul(elem_sz)).ok()
                    && (off % 8 == 0)
                    && (off as usize) + 8 <= PTR_BUF_LEN
                {
                    let stmt_start = prefix.rfind([';', '\n', '{']).map_or(0, |i| i + 1);
                    let pt = prefix[stmt_start..].trim_end();
                    let win = &pt[pt.len().saturating_sub(32)..];
                    if (win.ends_with("*)(") || win.ends_with("*)"))
                        && !root_fields[p].iter().any(|(o, _)| *o == off)
                    {
                        root_fields[p].push((off, None));
                    } else if !root_fields[p].iter().any(|(o, _)| *o == off) {
                        // Opaque pointer-field assigned to local `vX = arg_p[K];` and checked/passed.
                        let assign_pat = pt.trim_end();
                        if assign_pat.ends_with('=')
                            && !assign_pat.ends_with("==")
                            && !assign_pat.ends_with("!=")
                        {
                            let lhs = assign_pat[..assign_pat.len() - 1].trim_end();
                            let vlen = lhs
                                .bytes()
                                .rev()
                                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                .count();
                            let vname = &lhs[lhs.len() - vlen..];
                            if vlen > 0 && vname.starts_with('v') {
                                let null_chk = find_pat(fn_body, &mut pat, "", vname, " == 0")
                                    .is_some()
                                    || find_pat(fn_body, &mut pat, "", vname, " != 0").is_some();
                                let passed = find_pat(fn_body, &mut pat, "(", vname, ",").is_some()
                                    || find_pat(fn_body, &mut pat, ", ", vname, ")").is_some()
                                    || find_pat(fn_body, &mut pat, "(", vname, ")").is_some()
                                    || find_pat(fn_body, &mut pat, ", ", vname, ",").is_some();
                                if null_chk && passed {
                                    root_fields[p].push((off, None));
                                    root_zero_child_offs[p].insert(off);
                                }
                            }
                        }
                    }
                }
            }
            scan_i = after;
        }
        // Struct field positive assert-guard: `if (arg->field_XX <= 0) noreturn();`
        // or `v = arg->field_XX; if (v <= 0) noreturn();`
        let mut scan_g = fn_body;
        while let Some(pos) = find_pat(scan_g, &mut pat, arg_pat, "->field_", "") {
            let after_f = &scan_g[pos + pat.len()..];
            let hlen = after_f
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hlen > 0
                && let Ok(off) = u16::from_str_radix(&after_f[..hlen], 16)
                && (off % 4 == 0)
                && (off as usize) + 4 <= PTR_BUF_LEN
            {
                let rest = after_f[hlen..].trim_start();
                let mut check_tail: Option<&str> = None;
                if let Some(after_le) = rest.strip_prefix("<= 0)") {
                    check_tail = Some(after_le);
                } else {
                    let pre_s = scan_g[..pos].trim_end();
                    if pre_s.ends_with('=') && !pre_s.ends_with("==") {
                        let lhs = pre_s[..pre_s.len() - 1].trim_end();
                        let vlen = lhs
                            .bytes()
                            .rev()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            .count();
                        let vname = &lhs[lhs.len() - vlen..];
                        if vlen > 0 {
                            let if_pat = format!("if ({vname} <= 0)");
                            if let Some(ip) = after_f.find(&if_pat) {
                                check_tail = Some(&after_f[ip + if_pat.len()..]);
                            }
                        }
                    }
                }
                if let Some(tail) = check_tail {
                    let t = tail.trim_start_matches([')', ' ', '\t', '{']);
                    let clen = t
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if clen > 0
                        && t[clen..].trim_start().starts_with('(')
                        && is_known_noreturn_name(analysis, &t[..clen])
                        && !graph.pos_i32_fields.contains(&(p as u8, off))
                    {
                        graph.pos_i32_fields.push((p as u8, off));
                    }
                }
            }
            scan_g = after_f;
        }
        // Scan double-pointer dereferences `*{arg_pat}` used as a pointer base or passed to a callee.
        if elem_sz == 8
            && (find_pat(fn_body, &mut pat, "(*", arg_pat, " +").is_some()
                || find_pat(fn_body, &mut pat, "*)", arg_pat, "").is_some()
                || find_pat(fn_body, &mut pat, "*(", arg_pat, ")").is_some()
                || find_pat(fn_body, &mut pat, "(*", arg_pat, ")").is_some()
                || find_pat(fn_body, &mut pat, "*", arg_pat, " + ").is_some()
                || find_pat(fn_body, &mut pat, "*", arg_pat, "->").is_some()
                || find_pat(fn_body, &mut pat, ", *", arg_pat, "").is_some()
                || find_pat(fn_body, &mut pat, "(*", arg_pat, ",").is_some())
        {
            let mut scan_d = fn_body;
            let mut found_dbl_deref = false;
            let mut found_str_deref = false;
            while let Some(pos) = find_pat(scan_d, &mut pat, "*", arg_pat, "") {
                let prefix = &scan_d[..pos];
                let after = &scan_d[pos + pat.len()..];
                let after_t = after.trim_start();
                let pre_t = prefix.trim_end();
                let passed_as_arg = (pre_t.ends_with(',') || pre_t.ends_with('('))
                    && (after_t.starts_with(',') || after_t.starts_with(')'))
                    && !pre_t.ends_with("*)(");
                let is_ptr_use = after_t.starts_with('+')
                    || after_t.starts_with("->")
                    || after_t.starts_with('[')
                    || passed_as_arg
                    || (after_t.starts_with(')')
                        && (pre_t.ends_with("*)(")
                            || pre_t.ends_with("*(")
                            || pre_t.ends_with('(') && after_t[1..].trim_start().starts_with('+')));
                if is_ptr_use {
                    found_dbl_deref = true;
                    if passed_as_arg
                        || pre_t.ends_with("char *)(")
                        || pre_t.ends_with("int8_t *)(")
                        || pre_t.ends_with("uint8_t *)(")
                    {
                        found_str_deref = true;
                    }
                    break;
                }
                scan_d = after;
            }
            if found_dbl_deref {
                if !root_fields[p].iter().any(|(o, _)| *o == 0) {
                    root_fields[p].push((0, None));
                }
                if found_str_deref {
                    root_str_child_offs[p].insert(0);
                }
            }
        }
    }

    // 4. Allocate depth-1 (8..24) and depth-2 (24..32) child arena slots.
    let mut next_child = 8u8;
    let mut next_grand = 24u8;
    let mut child_structs: Vec<(u8, String)> = Vec::new();
    for (p, rfields) in root_fields
        .iter_mut()
        .enumerate()
        .take(sig.params.len().min(MAX_CERTIFY_ARITY))
    {
        if !sig.param_is_ptr[p] {
            continue;
        }
        rfields.retain(|(o, _)| o % 8 == 0);
        rfields.sort_by_key(|(o, _)| *o);
        rfields.dedup_by_key(|(o, _)| *o);
        for (off, child_st) in rfields.iter().take(6) {
            if next_child >= 24 {
                break;
            }
            let cslot = next_child;
            next_child += 1;
            graph.edges.push(PtrEdge {
                parent_slot: p as u8,
                offset: *off,
                child_slot: cslot,
            });
            graph.active_slots |= 1u32 << cslot;
            if root_str_child_offs[p].contains(off) {
                graph.str_slot_mask |= 1u32 << cslot;
            } else if root_zero_child_offs[p].contains(off) {
                graph.edges.push(PtrEdge {
                    parent_slot: cslot,
                    offset: 0,
                    child_slot: 33,
                });
            } else if child_st.is_none() {
                let low = format!("field_{off:x}");
                let up = format!("field_{off:X}");
                if !fn_body.contains(&low) && !fn_body.contains(&up) {
                    graph.edges.push(PtrEdge {
                        parent_slot: cslot,
                        offset: 0,
                        child_slot: 33,
                    });
                }
            }
            let mut wired_offs: Vec<u16> = Vec::new();
            let mut wired = 0usize;
            if let Some(st_name) = child_st {
                child_structs.push((cslot, st_name.clone()));
                if let Some(cfields) = struct_ptr_fields.get(st_name) {
                    for (coff, _) in cfields.iter().filter(|(o, _)| o % 8 == 0).take(2) {
                        if next_grand >= ARENA_SLOTS as u8 {
                            break;
                        }
                        let gslot = next_grand;
                        next_grand += 1;
                        graph.edges.push(PtrEdge {
                            parent_slot: cslot,
                            offset: *coff,
                            child_slot: gslot,
                        });
                        graph.active_slots |= 1u32 << gslot;
                        wired_offs.push(*coff);
                        child_structs.push((gslot, st_name.clone()));
                        wired += 1;
                    }
                }
            }
            if let Some(st_name) = child_st
                && let Some(cfields) = struct_ptr_fields.get(st_name)
            {
                for (coff, _) in cfields.iter().filter(|(o, _)| o % 8 == 0) {
                    if !wired_offs.contains(coff) {
                        graph.edges.push(PtrEdge {
                            parent_slot: cslot,
                            offset: *coff,
                            child_slot: 32,
                        });
                    }
                }
            }
            if wired == 0 && next_grand < ARENA_SLOTS as u8 {
                for (sname, cfields) in &struct_ptr_fields {
                    if find_pat(c_body, &mut pat, "struct ", sname, " **)").is_some() {
                        for (coff, _) in cfields.iter().filter(|(o, _)| o % 8 == 0).take(2) {
                            if next_grand >= ARENA_SLOTS as u8 {
                                break;
                            }
                            let gslot = next_grand;
                            next_grand += 1;
                            graph.edges.push(PtrEdge {
                                parent_slot: cslot,
                                offset: *coff,
                                child_slot: gslot,
                            });
                            graph.active_slots |= 1u32 << gslot;
                        }
                        break;
                    }
                }
            }
        }
        if rfields.is_empty()
            && !param_structs.contains_key(&p)
            && matches!(
                sig.params[p].as_str(),
                "char *"
                    | "const char *"
                    | "int8_t *"
                    | "const int8_t *"
                    | "uint8_t *"
                    | "const uint8_t *"
                    | "void *"
                    | "const void *"
            )
        {
            let arg_pat = match param_raw_names[p].as_deref() {
                Some(s) => s,
                None => {
                    default_arg_name.clear();
                    let _ = write!(default_arg_name, "arg{p}");
                    &default_arg_name
                }
            };
            let is_direct_buf_access = find_pat(fn_body, &mut pat, "", arg_pat, "->").is_some()
                || find_pat(fn_body, &mut pat, "", arg_pat, "[").is_some()
                || find_pat(fn_body, &mut pat, "*", arg_pat, "").is_some();
            let used_by_str_fn = [
                "strlen", "strnlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "strcpy",
                "strncpy", "strcat", "strncat", "strdup", "strndup", "strtol", "strtoul", "strtod",
                "atoi", "atol", "puts", "fputs", "printf", "fprintf", "sscanf",
            ]
            .iter()
            .any(|sf| {
                find_pat(fn_body, &mut pat, sf, "(", arg_pat).is_some()
                    || find_pat(fn_body, &mut pat, ", ", arg_pat, ")").is_some()
                        && fn_body.contains(&format!("{sf}("))
            });
            let is_opaque_forwarded_buf = !is_direct_buf_access
                && !used_by_str_fn
                && matches!(
                    sig.params[p].as_str(),
                    "uint8_t *" | "const uint8_t *" | "void *" | "const void *"
                );
            if is_opaque_forwarded_buf {
                graph.edges.insert(
                    0,
                    PtrEdge {
                        parent_slot: p as u8,
                        offset: 0,
                        child_slot: 33,
                    },
                );
            } else {
                graph.str_slot_mask |= 1u32 << p;
            }
        }
        // Wire `v = (struct S *)(argN[IDX])` casts from unstructured pointer roots (e.g. linked-list traversal)
        // and terminate all pointer fields of `struct S` in the child slot at NULL.
        if !param_structs.contains_key(&p) && elem_size_from_c_type(&sig.params[p]) == 8 {
            let arg_pat = match param_raw_names[p].as_deref() {
                Some(s) => s,
                None => {
                    default_arg_name.clear();
                    let _ = write!(default_arg_name, "arg{p}");
                    &default_arg_name
                }
            };
            let needle_pfx = format!(" *)({arg_pat}[");
            let mut scan = fn_body;
            while let Some(pos) = scan.find(&needle_pfx) {
                let before = &scan[..pos];
                let after = &scan[pos + needle_pfx.len()..];
                if let Some(st_pos) = before.rfind("(struct ")
                    && let Some(rb) = after.find(']')
                    && let Ok(idx) = after[..rb].trim().parse::<u64>()
                {
                    let sname = before[st_pos + "(struct ".len()..].trim();
                    let off = idx.saturating_mul(8);
                    if off + 8 <= PTR_BUF_LEN as u64
                        && let Ok(off16) = u16::try_from(off)
                    {
                        let existing_cslot = graph
                            .edges
                            .iter()
                            .find(|e| e.parent_slot == p as u8 && e.offset == off16)
                            .map(|e| e.child_slot);
                        let target_slot = match existing_cslot {
                            Some(cs) if cs < 32 => Some(cs),
                            Some(_) => None,
                            None if next_grand < ARENA_SLOTS as u8 => {
                                let cslot = next_grand;
                                next_grand += 1;
                                graph.edges.push(PtrEdge {
                                    parent_slot: p as u8,
                                    offset: off16,
                                    child_slot: cslot,
                                });
                                graph.active_slots |= 1u32 << cslot;
                                Some(cslot)
                            }
                            None => None,
                        };
                        if let Some(cslot) = target_slot {
                            child_structs.push((cslot, sname.to_owned()));
                            if let Some(cfields) = struct_ptr_fields.get(sname) {
                                for (coff, _) in cfields.iter().filter(|(o, _)| o % 8 == 0) {
                                    if !graph
                                        .edges
                                        .iter()
                                        .any(|e| e.parent_slot == cslot && e.offset == *coff)
                                    {
                                        graph.edges.push(PtrEdge {
                                            parent_slot: cslot,
                                            offset: *coff,
                                            child_slot: 32,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                scan = after;
            }
        }
        // Unreferenced struct-pointer root (forwarded directly to helper/destructor callees):
        // zero the entire 512-byte buffer so callees never follow small non-pointer seed words.
        if param_structs.contains_key(&p) {
            let arg_pat = match param_raw_names[p].as_deref() {
                Some(s) => s,
                None => {
                    default_arg_name.clear();
                    let _ = write!(default_arg_name, "arg{p}");
                    &default_arg_name
                }
            };
            let has_direct_access = find_pat(fn_body, &mut pat, "", arg_pat, "->").is_some()
                || find_pat(fn_body, &mut pat, "", arg_pat, "[").is_some()
                || find_pat(fn_body, &mut pat, "*", arg_pat, "").is_some();
            if !has_direct_access {
                graph.edges.retain(|e| e.parent_slot != p as u8);
                graph.edges.insert(
                    0,
                    PtrEdge {
                        parent_slot: p as u8,
                        offset: 0,
                        child_slot: 33,
                    },
                );
            }
        }
    }
    // Zero any function-pointer fields (`(*field_XX)()`) in matched root and child structs.
    let mut push_fnptr_nulls = |slot: u8, sname: &str| {
        if let Some(fns) = struct_fnptr_fields.get(sname) {
            for &off in fns.iter().take(4) {
                if !graph
                    .edges
                    .iter()
                    .any(|x| x.parent_slot == slot && x.offset == off)
                {
                    graph.edges.push(PtrEdge {
                        parent_slot: slot,
                        offset: off,
                        child_slot: 32,
                    });
                }
            }
        }
    };
    for (p, sname) in &param_structs {
        push_fnptr_nulls(*p as u8, sname);
    }
    for (cslot, sname) in &child_structs {
        push_fnptr_nulls(*cslot, sname);
    }
    drop(push_fnptr_nulls);
    // Zero unreferenced callee-owned 64-bit struct fields so callees (e.g. error-msg/free
    // paths) see NULL instead of small non-pointer seed values.
    for (p, sname) in &param_structs {
        if let Some(u64_fields) = struct_u64_fields.get(sname) {
            for (off, fname) in u64_fields {
                let low = format!("field_{off:x}");
                let up = format!("field_{off:X}");
                if !fn_body.contains(fname.as_str())
                    && !fn_body.contains(&low)
                    && !fn_body.contains(&up)
                    && !graph
                        .edges
                        .iter()
                        .any(|x| x.parent_slot == *p as u8 && x.offset == *off)
                {
                    graph.edges.push(PtrEdge {
                        parent_slot: *p as u8,
                        offset: *off,
                        child_slot: 32,
                    });
                }
            }
        }
    }
    // Ensure leaf/grandchild slots (24..32) terminate any self-referential or nested ptr fields at NULL.
    for (cslot, sname) in &child_structs {
        if *cslot >= 24
            && let Some(cfields) = struct_ptr_fields.get(sname)
        {
            for (coff, _) in cfields.iter().filter(|(o, _)| o % 8 == 0) {
                if !graph
                    .edges
                    .iter()
                    .any(|x| x.parent_slot == *cslot && x.offset == *coff)
                {
                    graph.edges.push(PtrEdge {
                        parent_slot: *cslot,
                        offset: *coff,
                        child_slot: 32,
                    });
                }
            }
        }
    }
    // Precondition-guided destructor/free null seeding: if `*_free(arg->field_XX)` or
    // `*_free(arg[N])` is called without being wired to a valid child struct, initialize
    // that slot to NULL so destructors take their clean no-op branch instead of faulting.
    let is_free_callee = |name: &str| -> bool {
        name == "free"
            || name.ends_with("_free")
            || name.ends_with("_destroy")
            || name.ends_with("_close")
            || name.ends_with("_release")
            || name.ends_with("_unref")
            || name.ends_with("_delete")
            || name.ends_with("_cleanup")
            || name.ends_with("Free")
    };
    for (p, raw_name) in param_raw_names
        .iter()
        .enumerate()
        .take(sig.params.len().min(MAX_CERTIFY_ARITY))
    {
        if !sig.param_is_ptr[p] {
            continue;
        }
        let arg_pat = match raw_name.as_deref() {
            Some(s) => s,
            None => {
                default_arg_name.clear();
                let _ = write!(default_arg_name, "arg{p}");
                &default_arg_name
            }
        };
        let elem_sz = elem_size_from_c_type(&sig.params[p]);
        let mut scan_c = fn_body;
        while let Some(lp) = scan_c.find('(') {
            let before = scan_c[..lp].trim_end();
            let clen = before
                .bytes()
                .rev()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let callee = &before[before.len() - clen..];
            let after = &scan_c[lp + 1..];
            if clen > 0
                && is_free_callee(callee)
                && let Some(rp) = after.find(')')
            {
                let arg_expr = after[..rp].trim();
                let first_arg = arg_expr.split(',').next().unwrap_or("").trim();
                let mut free_off: Option<u16> = None;
                if let Some(rest) = first_arg.strip_prefix(arg_pat) {
                    if let Some(idx_s) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        if elem_sz == 8 {
                            let idx_t = idx_s.trim();
                            let iv = if let Some(h) = idx_t
                                .strip_prefix("0x")
                                .or_else(|| idx_t.strip_prefix("0X"))
                            {
                                u64::from_str_radix(h, 16).ok()
                            } else {
                                idx_t.parse::<u64>().ok()
                            };
                            if let Some(i) = iv {
                                free_off = u16::try_from(i.saturating_mul(8))
                                    .ok()
                                    .filter(|&o| o % 8 == 0 && (o as usize) + 8 <= PTR_BUF_LEN);
                            }
                        }
                    } else if let Some(h) = rest.strip_prefix("->field_") {
                        let hlen = h.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
                        if hlen == h.len() && hlen > 0 {
                            free_off = u16::from_str_radix(h, 16)
                                .ok()
                                .filter(|&o| o % 8 == 0 && (o as usize) + 8 <= PTR_BUF_LEN);
                        }
                    }
                }
                if let Some(off) = free_off
                    && !graph
                        .edges
                        .iter()
                        .any(|x| x.parent_slot == p as u8 && x.offset == off)
                {
                    graph.edges.push(PtrEdge {
                        parent_slot: p as u8,
                        offset: off,
                        child_slot: 32,
                    });
                }
            }
            scan_c = after;
        }
    }
    graph
}

fn is_std_libc_decl_name(name: &str) -> bool {
    ZirEmulator::is_supported_certify_libc_stub(name)
        || matches!(
            name,
            "abort"
                | "exit"
                | "_exit"
                | "__stack_chk_fail"
                | "__stack_chk_fail_local"
                | "__chk_fail"
        )
}

fn is_unmodeled_intrinsic_name(sym: &str) -> bool {
    sym == "opaque"
        || sym.starts_with("x86_")
        || sym.starts_with("arm_")
        || sym.starts_with("mips_")
        || sym.starts_with("riscv_")
        || sym.starts_with("rvv_")
        || sym.starts_with("ppc_")
        || sym.starts_with("carry")
        || sym.starts_with("borrow")
        || sym.starts_with("overflow")
        || sym.starts_with("sborrow")
        || sym.starts_with("scarry")
}

fn has_bare_symbol_ref(body: &str, sym: &str) -> bool {
    let mut scan = body;
    while let Some(pos) = scan.find(sym) {
        let prev_ok = pos == 0
            || !scan[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after = &scan[pos + sym.len()..];
        let next_ch = after.chars().next();
        let next_ok = !next_ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok && !after.trim_start().starts_with('(') {
            return true;
        }
        scan = after;
    }
    false
}

#[derive(Clone, Debug)]
struct NativeCalleeBind {
    sym: String,
    ret_ty: String,
    va: Option<u64>,
    is_thumb: bool,
}

#[derive(Clone, Debug)]
struct NativeGlobalBind {
    sym: String,
    va: u64,
    size: usize,
    is_writable: bool,
}

#[derive(Clone, Debug)]
struct ZirCalleeStub {
    sym: String,
    ret_ty: String,
    id: u64,
    arity: u8,
    vas: Vec<u64>,
    is_noreturn: bool,
}

#[derive(Default)]
struct PreparedCand {
    cand_src: String,
    entry_sym: String,
    native_binds: Vec<NativeCalleeBind>,
    native_global_binds: Vec<NativeGlobalBind>,
    zir_stubs: Vec<ZirCalleeStub>,
    has_unmodeled_intrinsic: bool,
    bin_va_range: Option<(u64, u64)>,
}

fn push_unique_va(vas: &mut Vec<u64>, va: u64) {
    if !vas.contains(&va) {
        vas.push(va);
    }
}

fn resolve_symbol_vas(analysis: &Analysis, sym: &str) -> Vec<u64> {
    let mut vas = Vec::new();
    if let Some(hex) = sym.strip_prefix("sub_")
        && let Ok(va) = u64::from_str_radix(hex, 16)
    {
        push_unique_va(&mut vas, va);
    }
    for f in &analysis.functions {
        let fname_bare = f.name.split('@').next().unwrap_or(&f.name);
        let disp_match = analysis.display_name(f.start).is_some_and(|d| {
            let db = d.split('@').next().unwrap_or(d);
            d == sym || db == sym || zeus_decompiler::identifier(db) == sym
        });
        if f.name == sym
            || fname_bare == sym
            || zeus_decompiler::identifier(fname_bare) == sym
            || disp_match
        {
            push_unique_va(&mut vas, f.start);
        }
    }
    for s in &analysis.layout.symbols {
        let no_dll = s.name.rsplit('!').next().unwrap_or(&s.name);
        let bare = no_dll.split('@').next().unwrap_or(no_dll);
        if (s.name == sym
            || no_dll == sym
            || bare == sym
            || bare.strip_prefix('_') == Some(sym)
            || zeus_decompiler::identifier(bare) == sym)
            && let Some(va) = s.address
        {
            push_unique_va(&mut vas, va);
        }
    }
    for (&got_va, imp) in &analysis.layout.elf_got_imports {
        let bare = imp.split('@').next().unwrap_or(imp);
        if bare == sym
            || bare.strip_prefix('_') == Some(sym)
            || zeus_decompiler::identifier(bare) == sym
        {
            push_unique_va(&mut vas, got_va);
        }
    }
    vas
}

fn infer_call_site_arity_info(body: &str, sym: &str) -> (u8, Option<usize>) {
    let pat = format!("{sym}(");
    let mut fixed: Option<usize> = None;
    let mut scan = body;
    while let Some(pos) = scan.find(&pat) {
        let prev_ok = pos == 0
            || !scan[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let line_start = scan[..pos].rfind('\n').map_or(0, |p| p + 1);
        let line_prefix = scan[line_start..pos].trim_start();
        let is_decl = line_prefix.starts_with('#') || line_prefix.contains("extern ");
        let after = &scan[pos + pat.len()..];
        if prev_ok && !is_decl {
            let mut depth = 1usize;
            let mut commas = 0usize;
            let mut non_ws = false;
            let mut has_float_tok = false;
            let mut end_idx = None;
            let mut in_quote: Option<char> = None;
            let mut escaped = false;
            for (i, ch) in after.char_indices() {
                if let Some(q) = in_quote {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == q {
                        in_quote = None;
                    }
                    continue;
                }
                match ch {
                    '"' | '\'' => {
                        non_ws = true;
                        in_quote = Some(ch);
                    }
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(i);
                            break;
                        }
                    }
                    ',' if depth == 1 => commas += 1,
                    c if !c.is_whitespace() => non_ws = true,
                    _ => {}
                }
            }
            let Some(end) = end_idx else {
                return (0, None);
            };
            let args_s = &after[..end];
            if args_s.contains("float") || args_s.contains("double") || args_s.contains(".0") {
                has_float_tok = true;
            }
            let argc = if !non_ws { 0 } else { commas + 1 };
            if has_float_tok || argc > 4 {
                return (0, None);
            }
            match fixed {
                None => fixed = Some(argc),
                Some(prev) if prev != argc => return (0, None),
                Some(_) => {}
            }
        }
        scan = after;
    }
    match fixed {
        Some(n) => (n as u8, Some(n)),
        None => (0, None),
    }
}

fn is_c_header_fn_name(sym: &str) -> bool {
    matches!(
        sym,
        "atoi"
            | "atol"
            | "strtol"
            | "strtoul"
            | "strtoll"
            | "strtoull"
            | "strtod"
            | "qsort"
            | "bsearch"
            | "mkdtemp"
            | "mkstemp"
            | "mkostemp"
            | "strlcpy"
            | "strlcat"
            | "reallocarray"
            | "explicit_bzero"
            | "bzero"
            | "getline"
            | "getdelim"
            | "asprintf"
            | "vasprintf"
            | "strsep"
            | "strdup"
            | "strndup"
            | "getopt"
            | "realpath"
            | "read"
            | "write"
            | "open"
            | "close"
            | "dup"
            | "lseek"
            | "ftruncate"
            | "getpwnam"
            | "getgrnam"
            | "getservbyname"
            | "mkdir"
            | "unlink"
            | "stat"
            | "fstat"
            | "malloc"
            | "calloc"
            | "realloc"
            | "free"
            | "exit"
            | "abort"
    )
}

fn read_mapped_bytes_for_global(analysis: &Analysis, va: u64, max_len: usize) -> Option<Vec<u8>> {
    let sec = analysis.layout.section(va)?;
    if !sec.contains_file_address(va) {
        return None;
    }
    let avail = usize::try_from(sec.address.saturating_add(sec.size).saturating_sub(va))
        .unwrap_or(max_len)
        .min(max_len);
    if avail == 0 {
        return None;
    }
    let bytes = analysis.bytes_at(va, avail);
    (!bytes.is_empty()).then(|| bytes.to_vec())
}

fn resolve_got_target_bytes(analysis: &Analysis, got_va: u64) -> Option<Vec<u8>> {
    let imp = analysis.layout.elf_got_imports.get(&got_va)?;
    let bare = imp.split('@').next().unwrap_or(imp);
    for sym in &analysis.layout.symbols {
        if sym.kind == zeus_core::arch::SymbolKind::Import {
            continue;
        }
        let s_bare = sym.name.split('@').next().unwrap_or(&sym.name);
        if s_bare == bare
            && let Some(tva) = sym.address
            && let Some(bytes) = read_mapped_bytes_for_global(analysis, tva, 512)
        {
            return Some(bytes);
        }
    }
    None
}

fn write_c_byte_array(out: &mut String, prefix: &str, name: &str, len: usize, bytes: &[u8]) {
    let _ = write!(out, "{prefix}static const uint8_t {name}[{len}] = {{ ");
    if bytes.is_empty() {
        out.push_str("0x00");
    } else {
        for (i, b) in bytes.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "0x{b:02X}");
        }
    }
    out.push_str(" };\n");
}

fn write_c_mut_byte_array(out: &mut String, prefix: &str, name: &str, len: usize, bytes: &[u8]) {
    let _ = write!(out, "{prefix}static uint8_t {name}[{len}] = {{ ");
    if bytes.is_empty() {
        out.push_str("0x00");
    } else {
        for (i, b) in bytes.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "0x{b:02X}");
        }
    }
    out.push_str(" };\n");
}

fn section_is_writable_data(analysis: &Analysis, va: u64) -> bool {
    analysis.layout.section(va).is_some_and(|s| {
        !s.executable
            && !matches!(s.name.as_str(), ".got" | ".got.plt" | ".data.rel.ro")
            && (s.writable || matches!(s.name.as_str(), ".data" | ".bss" | ".sbss" | ".sdata"))
    })
}

fn parse_static_global_decl(trimmed: &str) -> Option<(&'static str, &'static str, usize, &str)> {
    let trimmed = trimmed
        .split_once("/*")
        .map_or(trimmed, |(head, _)| head)
        .trim();
    if !trimmed.ends_with(';') || trimmed.contains('=') {
        return None;
    }
    let (storage, rest) = if let Some(r) = trimmed.strip_prefix("static ") {
        ("static ", r)
    } else if let Some(r) = trimmed.strip_prefix("extern const ") {
        ("extern const ", r)
    } else {
        ("extern ", trimmed.strip_prefix("extern ")?)
    };
    const TYPES: &[(&str, &str, usize)] = &[
        ("uint8_t * ", "uint8_t *", 8),
        ("int8_t * ", "int8_t *", 8),
        ("uint16_t * ", "uint16_t *", 8),
        ("int16_t * ", "int16_t *", 8),
        ("uint32_t * ", "uint32_t *", 8),
        ("int32_t * ", "int32_t *", 8),
        ("uint64_t * ", "uint64_t *", 8),
        ("int64_t * ", "int64_t *", 8),
        ("uintptr_t ", "uintptr_t", 8),
        ("uint64_t ", "uint64_t", 8),
        ("int64_t ", "int64_t", 8),
        ("uint32_t ", "uint32_t", 4),
        ("int32_t ", "int32_t", 4),
        ("uint16_t ", "uint16_t", 2),
        ("int16_t ", "int16_t", 2),
        ("uint8_t ", "uint8_t", 1),
    ];
    for &(ty_pfx, elem_ty, elem_sz) in TYPES {
        if let Some(body) = rest.strip_prefix(ty_pfx)
            && body.trim_start().starts_with("g_")
        {
            return Some((storage, elem_ty, elem_sz, body.trim_end_matches(';')));
        }
    }
    None
}

fn global_hash_spec(binds: &[NativeGlobalBind]) -> String {
    let mut parts = Vec::new();
    for g in binds {
        if g.is_writable && g.size > 0 {
            let sz = g.size.min(256);
            parts.push(format!("{:x}:{sz}", g.va));
        }
    }
    parts.sort();
    parts.dedup();
    parts.join(",")
}

const C_ZIR_STUB_MACROS: &str = r#"#define __hoz_zarg(x) _Generic((x), int32_t: (uintptr_t)(uint32_t)(x), int16_t: (uintptr_t)(uint16_t)(x), int8_t: (uintptr_t)(uint8_t)(x), default: (uintptr_t)(x))
extern void *hoz_libc_malloc(size_t n);
extern void *hoz_libc_calloc(size_t a, size_t b);
extern void *hoz_libc_realloc(void *p, size_t n);
extern void hoz_libc_free(void *p);
extern char *hoz_libc_strdup(const char *s);
extern uintptr_t hoz_libc_RtlFillMemory(void *d, size_t n, int c);
extern void hoz_libc_bzero(void *d, size_t n);
extern uintptr_t hoz_libc_GetProcessHeap(void);
extern void *hoz_libc_HeapAlloc(uintptr_t h, uint32_t f, size_t n);
extern int hoz_libc_HeapFree(uintptr_t h, uint32_t f, void *p);
extern void *hoz_libc_errno_location(void);
extern void *hoz_libc_ctype_toupper_loc(void);
extern void *hoz_libc_ctype_tolower_loc(void);
"#;

fn noreturn_macro_rhs(ret_ty: &str) -> String {
    match ret_ty.trim() {
        "void" => "abort()".to_owned(),
        "void *" => "(abort(), (void *)0)".to_owned(),
        "float" => "(abort(), 0.0f)".to_owned(),
        "double" => "(abort(), 0.0)".to_owned(),
        other => format!("(abort(), ({other})0)"),
    }
}

fn parse_rodata_array_macro(after_def: &str) -> Option<(&str, &'static str, usize, usize, u64)> {
    const TYPES: &[(&str, usize)] = &[
        ("uint8_t", 1),
        ("int8_t", 1),
        ("uint16_t", 2),
        ("int16_t", 2),
        ("uint32_t", 4),
        ("int32_t", 4),
        ("uint64_t", 8),
        ("int64_t", 8),
    ];
    for &(elem_ty, elem_sz) in TYPES {
        let pat = format!("(*(const {elem_ty} (*)[");
        if let Some(arr_pos) = after_def.find(&pat) {
            let sym_name = after_def[..arr_pos].trim();
            let after_br = &after_def[arr_pos + pat.len()..];
            let rb = after_br.find(']')?;
            let n = after_br[..rb].parse::<usize>().ok()?;
            let hex_start = after_br[rb..].find("0x")?;
            let after_hex = &after_br[rb + hex_start + 2..];
            let hlen = after_hex
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            let va = u64::from_str_radix(&after_hex[..hlen], 16).ok()?;
            return Some((sym_name, elem_ty, elem_sz, n, va));
        }
    }
    None
}

fn write_c_typed_int_array(
    out: &mut String,
    elem_ty: &str,
    elem_sz: usize,
    name: &str,
    count: usize,
    raw: &[u8],
) {
    let mut vals: Vec<u64> = Vec::with_capacity(count);
    for idx in 0..count {
        let off = idx.saturating_mul(elem_sz);
        if off >= raw.len() {
            break;
        }
        let mut buf = [0u8; 8];
        let avail = (raw.len() - off).min(elem_sz);
        buf[..avail].copy_from_slice(&raw[off..off + avail]);
        vals.push(u64::from_le_bytes(buf));
    }
    let nz_len = vals.iter().rposition(|&v| v != 0).map_or(1, |i| i + 1);
    let _ = writeln!(out, "static const {elem_ty} {name}[{count}] = {{");
    for (i, &val) in vals.iter().take(nz_len).enumerate() {
        if i % 8 == 0 {
            out.push_str("    ");
        }
        let _ = write!(out, "({elem_ty})0x{val:X}ULL, ");
        if i % 8 == 7 || i + 1 == nz_len {
            out.push('\n');
        }
    }
    out.push_str("};\n");
}

fn replace_c_ident_outside_strings(src: &str, from: &str, to: &str) -> (String, bool) {
    if from.is_empty() || !src.contains(from) {
        return (src.to_owned(), false);
    }
    let bytes = src.as_bytes();
    let from_bytes = from.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = String::with_capacity(src.len() + 32);
    let mut i = 0usize;
    let mut changed = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if i + from_bytes.len() <= bytes.len() && &bytes[i..i + from_bytes.len()] == from_bytes {
            let prev_ok = i == 0 || !is_ident(bytes[i - 1]);
            let next_ok =
                i + from_bytes.len() == bytes.len() || !is_ident(bytes[i + from_bytes.len()]);
            if prev_ok && next_ok {
                let mut p = i;
                while p > 0 && bytes[p - 1].is_ascii_whitespace() {
                    p -= 1;
                }
                let is_field = p > 0
                    && (bytes[p - 1] == b'.'
                        || (p >= 2 && bytes[p - 2] == b'-' && bytes[p - 1] == b'>'));
                if !is_field {
                    out.push_str(to);
                    i += from_bytes.len();
                    changed = true;
                    continue;
                }
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, changed)
}

fn prepare_cand_c(
    analysis: &Analysis,
    c_body: &str,
    sig: &ParsedSignature,
    native_mode: bool,
) -> PreparedCand {
    let mut weak_decls: BTreeMap<String, String> = BTreeMap::new();
    let mut body_buf = String::with_capacity(c_body.len());
    let mut top_defs = String::new();
    let mut seen_ext_data: BTreeSet<String> = BTreeSet::new();
    let mut native_global_binds: Vec<NativeGlobalBind> = Vec::new();
    let mut skip_pp_cont = false;
    let is_go_body = c_body.contains("r14 + 0x10") || c_body.contains("runtime_morestack");

    for raw_line in c_body.lines() {
        let trimmed = raw_line.trim();
        if skip_pp_cont {
            skip_pp_cont = raw_line.trim_end().ends_with('\\');
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("__attribute__((weak)) extern ") {
            let no_semi = rest.trim_end_matches(';').trim();
            let (base_ret, items_str) = if let Some(r) = no_semi.strip_prefix("unsigned __int128 ")
            {
                ("unsigned __int128", r)
            } else if let Some(r) = no_semi.strip_prefix("uintptr_t ") {
                ("uintptr_t", r)
            } else if let Some(r) = no_semi.strip_prefix("void ") {
                ("void", r)
            } else if let Some(r) = no_semi.strip_prefix("int ") {
                ("int", r)
            } else if let Some(r) = no_semi.strip_prefix("float ") {
                ("float", r)
            } else if let Some(r) = no_semi.strip_prefix("double ") {
                ("double", r)
            } else {
                ("uintptr_t", no_semi)
            };
            let mut kept_n = 0usize;
            for item in items_str.split(',') {
                let it = item.trim();
                let is_ptr_ret = it.starts_with('*');
                let sym = it
                    .trim_start_matches('*')
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim();
                if sym.is_empty() {
                    continue;
                }
                if sym.starts_with("_mm_") || sym.starts_with("__builtin_") {
                    if kept_n == 0 {
                        let _ = write!(body_buf, "    __attribute__((weak)) extern {base_ret} ");
                    } else {
                        body_buf.push_str(", ");
                    }
                    body_buf.push_str(it);
                    kept_n += 1;
                    continue;
                }
                let ret_ty = if is_ptr_ret && base_ret == "void" {
                    "void *".to_owned()
                } else {
                    base_ret.to_owned()
                };
                weak_decls.insert(sym.to_owned(), ret_ty);
            }
            if kept_n > 0 {
                body_buf.push_str(";\n");
            }
            continue;
        }
        if !native_mode
            && let Some(rest) = trimmed.strip_prefix("extern ")
            && let Some(no_semi) = rest.strip_suffix(';')
            && let Some(lp) = no_semi.find('(')
            && no_semi.trim_end().ends_with(')')
        {
            let before_lp = no_semi[..lp].trim();
            if let Some(split_pos) =
                before_lp.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            {
                let sym = &before_lp[split_pos + 1..];
                let raw_ret = before_lp[..=split_pos].trim();
                if !sym.is_empty()
                    && !raw_ret.is_empty()
                    && !raw_ret.contains(',')
                    && ZirEmulator::is_supported_certify_libc_stub(sym)
                {
                    let ret_ty = match raw_ret {
                        "void" => "void",
                        "void *" | "char *" | "const char *" | "uint8_t *" | "int8_t *" => "void *",
                        "int" | "int32_t" => "int",
                        _ => "uintptr_t",
                    };
                    weak_decls.insert(sym.to_owned(), ret_ty.to_owned());
                    continue;
                }
            }
        }
        if trimmed.starts_with("#define _mm_loadu_si128(")
            || trimmed.starts_with("#define _mm_storeu_si128(")
        {
            skip_pp_cont = raw_line.trim_end().ends_with('\\');
            continue;
        }
        if let Some(after_def) = trimmed.strip_prefix("#define g_")
            && let Some((sym_name, elem_ty, elem_sz, n, va)) = parse_rodata_array_macro(after_def)
        {
            let cap = n.clamp(1, 4096);
            let byte_len = cap.saturating_mul(elem_sz).min(16_384);
            let mut gname = String::with_capacity(2 + sym_name.len());
            gname.push_str("g_");
            gname.push_str(sym_name);
            if native_mode
                && analysis
                    .layout
                    .section(va)
                    .is_some_and(|sec| !sec.executable)
            {
                if seen_ext_data.insert(gname.clone()) {
                    let _ = writeln!(
                        top_defs,
                        "uint8_t *__hoz_g_{gname} = NULL;\n#define {gname} (*(const {elem_ty} (*)[{cap}])__hoz_g_{gname})"
                    );
                    native_global_binds.push(NativeGlobalBind {
                        sym: gname,
                        va,
                        size: byte_len.clamp(1, 64),
                        is_writable: false,
                    });
                }
                continue;
            }
            let raw = read_mapped_bytes_for_global(analysis, va, byte_len).unwrap_or_default();
            if elem_sz == 1 && elem_ty == "uint8_t" {
                let nz_len = raw.iter().rposition(|&b| b != 0).map_or(1, |i| i + 1);
                let slice = if raw.is_empty() {
                    &[][..]
                } else {
                    &raw[..nz_len]
                };
                write_c_byte_array(&mut top_defs, "", &gname, cap, slice);
            } else {
                write_c_typed_int_array(&mut top_defs, elem_ty, elem_sz, &gname, cap, &raw);
            }
            continue;
        }
        if let Some(after_def) = trimmed.strip_prefix("#define ")
            && let Some(lp) = after_def.find("(...)")
        {
            let sym = after_def[..lp].trim();
            if weak_decls.contains_key(sym)
                && !sym.starts_with("_mm_")
                && !sym.starts_with("__builtin_")
            {
                skip_pp_cont = raw_line.trim_end().ends_with('\\');
                continue;
            }
        }
        if let Some((is_u8_array, ext_rest)) = trimmed
            .strip_prefix("extern uintptr_t ")
            .map(|r| (false, r))
            .or_else(|| trimmed.strip_prefix("extern uint8_t ").map(|r| (true, r)))
            && ext_rest.ends_with(';')
            && !ext_rest.contains('(')
        {
            for part in ext_rest.trim_end_matches(';').split(',') {
                let ident = part.trim().trim_end_matches("[]").trim();
                if ident.is_empty() || !seen_ext_data.insert(ident.to_owned()) {
                    continue;
                }
                let sym_va = analysis
                    .layout
                    .symbols
                    .iter()
                    .find(|s| {
                        s.name == ident
                            || s.name.strip_prefix('_') == Some(ident)
                            || zeus_decompiler::identifier(&s.name) == ident
                    })
                    .and_then(|s| s.address)
                    .filter(|&va| {
                        analysis
                            .layout
                            .section(va)
                            .is_some_and(|sec| !sec.executable)
                    });
                if native_mode && let Some(va) = sym_va {
                    let is_writable = section_is_writable_data(analysis, va);
                    let sym_sz = analysis
                        .layout
                        .symbols
                        .iter()
                        .find(|s| s.address == Some(va) && s.size > 0)
                        .map_or(8usize, |s| (s.size as usize).clamp(1, 64));
                    let _ = writeln!(
                        top_defs,
                        "uint8_t *__hoz_g_{ident} = NULL;\n#define {ident} __hoz_g_{ident}"
                    );
                    native_global_binds.push(NativeGlobalBind {
                        sym: ident.to_owned(),
                        va,
                        size: sym_sz,
                        is_writable,
                    });
                } else {
                    let data = sym_va
                        .and_then(|va| read_mapped_bytes_for_global(analysis, va, 4096))
                        .unwrap_or_else(|| vec![0u8; 256]);
                    let is_got_copy_data = sym_va.is_some_and(|va| {
                        analysis.layout.elf_got_imports.contains_key(&va)
                            && data.iter().take(8).all(|&b| b == 0)
                    });
                    if is_got_copy_data {
                        let words = data.len().div_ceil(8).max(1);
                        if is_u8_array {
                            let _ = writeln!(
                                top_defs,
                                "static uintptr_t __hoz_ext_{ident}[{words}] = {{ (uintptr_t)__hoz_ext_{ident} }};\n#define {ident} ((uint8_t *)__hoz_ext_{ident})"
                            );
                        } else {
                            let _ = writeln!(
                                top_defs,
                                "static uintptr_t __hoz_ext_{ident}[{words}] = {{ (uintptr_t)__hoz_ext_{ident} }};\nstatic uintptr_t __hoz_extptr_{ident} = (uintptr_t)__hoz_ext_{ident};\n#define {ident} __hoz_extptr_{ident}"
                            );
                        }
                    } else {
                        let arr_name = format!("__hoz_ext_{ident}");
                        write_c_mut_byte_array(&mut top_defs, "", &arr_name, data.len(), &data);
                        if is_u8_array {
                            let _ = writeln!(top_defs, "#define {ident} {arr_name}");
                        } else {
                            let _ = writeln!(
                                top_defs,
                                "static uintptr_t __hoz_extptr_{ident} = (uintptr_t){arr_name};\n#define {ident} __hoz_extptr_{ident}"
                            );
                        }
                    }
                }
            }
            continue;
        }
        if let Some(after_s) = trimmed.strip_prefix("static struct ")
            && let Some(semi) = after_s.find(';')
            && let Some((sname, gident)) = after_s[..semi].trim().split_once(' ')
            && let Some(hex) = gident.trim().strip_prefix("g_")
            && !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && !sname.is_empty()
            && sname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && let Ok(va) = u64::from_str_radix(hex, 16)
        {
            let bind_name = format!("g_{hex}");
            if native_mode
                && analysis
                    .layout
                    .section(va)
                    .is_some_and(|sec| !sec.executable)
            {
                if seen_ext_data.insert(bind_name.clone()) {
                    let is_writable = section_is_writable_data(analysis, va);
                    let _ = writeln!(top_defs, "uint8_t *__hoz_g_{bind_name} = NULL;");
                    let _ = writeln!(
                        body_buf,
                        "    #define {bind_name} (*(struct {sname} *)__hoz_g_{bind_name})"
                    );
                    native_global_binds.push(NativeGlobalBind {
                        sym: bind_name,
                        va,
                        size: 64,
                        is_writable,
                    });
                }
                continue;
            }
            if !native_mode && let Some(raw_bytes) = read_mapped_bytes_for_global(analysis, va, 512)
            {
                let arr_name = format!("__hoz_gs_{hex}");
                write_c_mut_byte_array(
                    &mut top_defs,
                    "",
                    &arr_name,
                    raw_bytes.len().max(256),
                    &raw_bytes,
                );
                let _ = writeln!(
                    body_buf,
                    "    #define {bind_name} (*(struct {sname} *){arr_name})"
                );
                continue;
            }
        }
        if let Some((_pfx, elem_ty, elem_sz, body)) = parse_static_global_decl(trimmed) {
            let is_u8_ptr = elem_ty.ends_with('*');
            let is_u64 = elem_ty == "uint64_t" || elem_ty == "uintptr_t";
            for item in body.split(',') {
                let it = item.trim();
                if let Some(lb) = it.find('[')
                    && let Some(rb) = it.find(']')
                    && let Some(hex) = it[..lb].strip_prefix("g_")
                    && let Ok(va) = u64::from_str_radix(hex, 16)
                    && let Ok(cnt) = it[lb + 1..rb].parse::<usize>()
                    && cnt > 0
                {
                    let byte_len = cnt.saturating_mul(elem_sz);
                    if native_mode
                        && analysis
                            .layout
                            .section(va)
                            .is_some_and(|sec| !sec.executable)
                    {
                        let bind_name = format!("g_{hex}");
                        if seen_ext_data.insert(bind_name.clone()) {
                            let is_got_slot = analysis.layout.elf_got_imports.contains_key(&va);
                            let is_writable =
                                !is_got_slot && section_is_writable_data(analysis, va);
                            let _ = writeln!(
                                top_defs,
                                "uint8_t *__hoz_g_{bind_name} = NULL;\n#define {bind_name} (*({elem_ty} (*)[{cnt}])__hoz_g_{bind_name})"
                            );
                            native_global_binds.push(NativeGlobalBind {
                                sym: bind_name,
                                va,
                                size: byte_len.clamp(1, 64),
                                is_writable,
                            });
                            if is_got_slot
                                && let Some(imp) = analysis.layout.elf_got_imports.get(&va)
                            {
                                let bare = imp.split('@').next().unwrap_or(imp);
                                if let Some(sym) = analysis.layout.symbols.iter().find(|s| {
                                    s.kind != zeus_core::arch::SymbolKind::Import
                                        && s.name.split('@').next().unwrap_or(&s.name) == bare
                                }) && let Some(tva) = sym.address
                                    && section_is_writable_data(analysis, tva)
                                {
                                    let sym_sz = if sym.size > 0 {
                                        (sym.size as usize).clamp(1, 64)
                                    } else {
                                        8
                                    };
                                    native_global_binds.push(NativeGlobalBind {
                                        sym: String::new(),
                                        va: tva,
                                        size: sym_sz,
                                        is_writable: true,
                                    });
                                }
                            }
                        }
                        continue;
                    }
                    if is_u8_ptr {
                        if let Some(bytes) = resolve_got_target_bytes(analysis, va)
                            .or_else(|| read_mapped_bytes_for_global(analysis, va, 512))
                        {
                            let arr_name = format!("__hoz_got_{hex}");
                            write_c_mut_byte_array(
                                &mut top_defs,
                                "",
                                &arr_name,
                                bytes.len(),
                                &bytes,
                            );
                            let _ = writeln!(
                                body_buf,
                                "    static {elem_ty} g_{hex}[{cnt}] = {{ ({elem_ty}){arr_name} }};"
                            );
                            continue;
                        }
                    } else if let Some(got_bytes) = resolve_got_target_bytes(analysis, va) {
                        let arr_name = format!("__hoz_got_{hex}");
                        write_c_mut_byte_array(
                            &mut top_defs,
                            "",
                            &arr_name,
                            got_bytes.len(),
                            &got_bytes,
                        );
                        if is_u64 {
                            let _ = writeln!(
                                body_buf,
                                "    static uint64_t g_{hex}[{cnt}] = {{ (uint64_t)(uintptr_t){arr_name} }};"
                            );
                        } else {
                            let got_bytes_len = cnt.saturating_mul(8).max(1);
                            let _ = writeln!(
                                body_buf,
                                "    static uint64_t __hoz_gp_{hex}[{cnt}] = {{ (uint64_t)(uintptr_t){arr_name} }};\n    #define g_{hex} (*(uint8_t (*)[{got_bytes_len}])__hoz_gp_{hex})"
                            );
                        }
                        continue;
                    }
                    if !is_u8_ptr
                        && let Some(raw_bytes) = read_mapped_bytes_for_global(
                            analysis,
                            va,
                            if elem_sz == 1 {
                                byte_len.max(4096)
                            } else {
                                byte_len
                            },
                        )
                        && raw_bytes.iter().any(|&b| b != 0)
                    {
                        if is_u64 {
                            let _ = write!(body_buf, "    static uint64_t g_{hex}[{cnt}] = {{ ");
                            for idx in 0..cnt {
                                if idx > 0 {
                                    body_buf.push_str(", ");
                                }
                                let off = idx * 8;
                                let mut buf = [0u8; 8];
                                if off < raw_bytes.len() {
                                    let n = (raw_bytes.len() - off).min(8);
                                    buf[..n].copy_from_slice(&raw_bytes[off..off + n]);
                                }
                                let _ = write!(body_buf, "0x{:X}ULL", u64::from_le_bytes(buf));
                            }
                            body_buf.push_str(" };\n");
                        } else if elem_sz == 1 {
                            let mut gname = String::with_capacity(2 + hex.len());
                            gname.push_str("g_");
                            gname.push_str(hex);
                            write_c_byte_array(
                                &mut body_buf,
                                "    ",
                                &gname,
                                cnt.max(4096).max(raw_bytes.len()),
                                &raw_bytes,
                            );
                        } else {
                            let _ = write!(body_buf, "    static {elem_ty} g_{hex}[{cnt}] = {{ ");
                            for idx in 0..cnt {
                                if idx > 0 {
                                    body_buf.push_str(", ");
                                }
                                let off = idx * elem_sz;
                                let mut buf = [0u8; 8];
                                if off < raw_bytes.len() {
                                    let n = (raw_bytes.len() - off).min(elem_sz);
                                    buf[..n].copy_from_slice(&raw_bytes[off..off + n]);
                                }
                                let _ = write!(body_buf, "0x{:X}ULL", u64::from_le_bytes(buf));
                            }
                            body_buf.push_str(" };\n");
                        }
                        continue;
                    }
                }
                let _ = writeln!(body_buf, "    static {elem_ty} {it};");
            }
            continue;
        }
        let mut line = if raw_line.contains("fs_base") || raw_line.contains("gs_base") {
            raw_line
                .replace("fs_base = 0ULL,", "fs_base = (uintptr_t)__hoz_tls_blk,")
                .replace("fs_base = 0ULL;", "fs_base = (uintptr_t)__hoz_tls_blk;")
                .replace("gs_base = 0ULL,", "gs_base = (uintptr_t)__hoz_tls_blk,")
                .replace("gs_base = 0ULL;", "gs_base = (uintptr_t)__hoz_tls_blk;")
                .replace("fs_base = 0,", "fs_base = (uintptr_t)__hoz_tls_blk,")
                .replace("fs_base = 0;", "fs_base = (uintptr_t)__hoz_tls_blk;")
                .replace("gs_base = 0,", "gs_base = (uintptr_t)__hoz_tls_blk,")
                .replace("gs_base = 0;", "gs_base = (uintptr_t)__hoz_tls_blk;")
                .replace(
                    "uintptr_t fs_base;",
                    "uintptr_t fs_base = (uintptr_t)__hoz_tls_blk;",
                )
                .replace(
                    "uintptr_t gs_base;",
                    "uintptr_t gs_base = (uintptr_t)__hoz_tls_blk;",
                )
        } else {
            raw_line.to_owned()
        };
        if is_go_body && (line.contains("r14 = 0") || line.contains("rsp = 0")) {
            line = line
                .replace("r14 = 0,", "r14 = (uintptr_t)__hoz_tls_blk,")
                .replace("r14 = 0;", "r14 = (uintptr_t)__hoz_tls_blk;")
                .replace("rsp = 0,", "rsp = 0x7fff0008ULL,")
                .replace("rsp = 0;", "rsp = 0x7fff0008ULL;");
        }
        if matches!(
            analysis.layout.architecture,
            Architecture::RiscV64 | Architecture::RiscV32
        ) {
            if line.contains("tp = 0") || line.contains("uintptr_t tp;") {
                let rep = if native_mode {
                    "tp = 0; { uintptr_t _tp = 0; __asm__ volatile(\"mv %0, tp\" : \"=r\"(_tp)); tp = _tp; }"
                } else {
                    "tp = (uintptr_t)__hoz_tls_blk;"
                };
                line = line
                    .replace("uintptr_t tp;", &format!("uintptr_t {rep}"))
                    .replace("tp = 0ULL;", rep)
                    .replace("tp = 0;", rep);
            }
            if native_mode && (line.contains("gp = 0") || line.contains("uintptr_t gp;")) {
                let rep = "gp = 0; { uintptr_t _gp = 0; __asm__ volatile(\"mv %0, gp\" : \"=r\"(_gp)); gp = _gp; }";
                line = line
                    .replace("uintptr_t gp;", &format!("uintptr_t {rep}"))
                    .replace("gp = 0ULL;", rep)
                    .replace("gp = 0;", rep);
            }
        }
        body_buf.push_str(&line);
        body_buf.push('\n');
    }

    let mut native_binds = Vec::new();
    let mut zir_stubs = Vec::new();
    let mut callee_macros = String::new();
    let mut has_unmodeled_intrinsic = false;
    for (sym, ret_ty) in &weak_decls {
        if zeus_decompiler::export_c::runtime_helpers::is_supported_rvv_helper(sym) {
            continue;
        }
        if is_std_libc_decl_name(sym) {
            if matches!(
                sym.as_str(),
                "exit" | "_exit" | "__stack_chk_fail" | "__stack_chk_fail_local" | "__chk_fail"
            ) {
                let rhs = noreturn_macro_rhs(ret_ty);
                let _ = writeln!(callee_macros, "#define {sym}(...) {rhs}");
            } else if !native_mode && ZirEmulator::is_supported_certify_libc_stub(sym) {
                let canon = ZirEmulator::normalize_libc_stub_name(sym);
                let macro_rhs = match canon {
                    "malloc" => "hoz_libc_malloc(__VA_ARGS__)",
                    "calloc" => "hoz_libc_calloc(__VA_ARGS__)",
                    "realloc" => "hoz_libc_realloc(__VA_ARGS__)",
                    "free" => "hoz_libc_free(__VA_ARGS__)",
                    "strdup" => "hoz_libc_strdup(__VA_ARGS__)",
                    "RtlCopyMemory" => "memcpy(__VA_ARGS__)",
                    "RtlMoveMemory" => "memmove(__VA_ARGS__)",
                    "RtlZeroMemory" => "hoz_libc_bzero(__VA_ARGS__)",
                    "RtlFillMemory" => "hoz_libc_RtlFillMemory(__VA_ARGS__)",
                    "lstrlenA" => "strlen(__VA_ARGS__)",
                    "lstrcmpA" => "strcmp(__VA_ARGS__)",
                    "GetProcessHeap" => "hoz_libc_GetProcessHeap()",
                    "HeapAlloc" => "hoz_libc_HeapAlloc(__VA_ARGS__)",
                    "HeapFree" => "hoz_libc_HeapFree(__VA_ARGS__)",
                    "bzero" => "hoz_libc_bzero(__VA_ARGS__)",
                    "errno_location" | "_errno_location" | "__errno_location" => {
                        "hoz_libc_errno_location()"
                    }
                    "ctype_toupper_loc" | "_ctype_toupper_loc" | "__ctype_toupper_loc" => {
                        "hoz_libc_ctype_toupper_loc()"
                    }
                    "ctype_tolower_loc" | "_ctype_tolower_loc" | "__ctype_tolower_loc" => {
                        "hoz_libc_ctype_tolower_loc()"
                    }
                    _ => "",
                };
                if !macro_rhs.is_empty() {
                    let _ = writeln!(callee_macros, "#define {sym}(...) {macro_rhs}");
                }
            } else if native_mode
                && matches!(sym.as_str(), "__ctype_toupper_loc" | "__ctype_tolower_loc")
            {
                let _ = writeln!(callee_macros, "#define {sym}() ((void *)({sym})())");
            }
            continue;
        }
        if native_mode {
            let va = resolve_symbol_vas(analysis, sym).into_iter().find(|&v| {
                analysis.layout.section(v).is_some_and(|s| {
                    s.executable && !matches!(s.name.as_str(), ".plt" | ".plt.sec" | ".plt.got")
                })
            });
            if va.is_none() && is_unmodeled_intrinsic_name(sym) {
                has_unmodeled_intrinsic = true;
            }
            let zero = match ret_ty.as_str() {
                "void" => "(void)0",
                "float" => "0.0f",
                "double" => "0.0",
                _ => "0",
            };
            let _ = writeln!(top_defs, "{ret_ty} (*__hoz_real_{sym})() = NULL;");
            if sym != &sig.fn_sym
                && !is_c_header_fn_name(sym)
                && has_bare_symbol_ref(&body_buf, sym)
            {
                if va.is_some() {
                    body_buf = body_buf.replace(&format!("&{sym}"), &format!("(__hoz_real_{sym})"));
                }
                if ret_ty == "void" {
                    let _ = writeln!(
                        top_defs,
                        "static void {sym}(uintptr_t _a0, uintptr_t _a1, uintptr_t _a2, uintptr_t _a3, uintptr_t _a4, uintptr_t _a5) {{ if (__hoz_real_{sym}) __hoz_real_{sym}(_a0, _a1, _a2, _a3, _a4, _a5); }}"
                    );
                } else {
                    let _ = writeln!(
                        top_defs,
                        "static {ret_ty} {sym}(uintptr_t _a0, uintptr_t _a1, uintptr_t _a2, uintptr_t _a3, uintptr_t _a4, uintptr_t _a5) {{ return (__hoz_real_{sym}) ? __hoz_real_{sym}(_a0, _a1, _a2, _a3, _a4, _a5) : {zero}; }}"
                    );
                }
            }
            let _ = writeln!(
                callee_macros,
                "#define {sym}(...) ((__hoz_real_{sym}) ? (__hoz_real_{sym})(__VA_ARGS__) : {zero})"
            );
            let callee_is_thumb = va.is_some_and(|v| is_thumb_va(analysis, v));
            native_binds.push(NativeCalleeBind {
                sym: sym.clone(),
                ret_ty: ret_ty.clone(),
                va,
                is_thumb: callee_is_thumb,
            });
        } else {
            let id = fnv1a_64_step(sym.as_bytes(), FNV_OFFSET);
            let (arity, exact_argc) = infer_call_site_arity_info(&body_buf, sym);
            let vas = resolve_symbol_vas(analysis, sym);
            let is_noreturn_callee = vas.iter().any(|&va| {
                analysis.noreturn_functions.contains(&va)
                    || zeus_decompiler::interproc::compute_subgraph_summaries(analysis, va, 4)
                        .get(&va)
                        .is_some_and(|s| s.noreturn)
            }) || matches!(
                sym.as_str(),
                "_gpgrt_log_assert"
                    | "gpgrt_log_assert"
                    | "gpgrt_log_fatal"
                    | "gpgrt_log_bug"
                    | "log_fatal"
                    | "log_bug"
            );
            let is_unmodeled = vas.is_empty() && is_unmodeled_intrinsic_name(sym);
            let is_void = ret_ty == "void";
            let dummy_ret = if is_void {
                ""
            } else if ret_ty == "void *" {
                " return NULL;"
            } else {
                " return 0;"
            };
            if is_unmodeled {
                has_unmodeled_intrinsic = true;
                let _ = writeln!(
                    top_defs,
                    "static {ret_ty} __hoz_stub_{sym}(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {{ (void)a0; (void)a1; (void)a2; (void)a3;{dummy_ret} }}"
                );
            } else {
                let _ = writeln!(
                    top_defs,
                    "extern {ret_ty} __hoz_stub_{sym}(uintptr_t, uintptr_t, uintptr_t, uintptr_t);"
                );
            }
            if sym != &sig.fn_sym
                && !is_c_header_fn_name(sym)
                && has_bare_symbol_ref(&body_buf, sym)
            {
                let kw = if is_void { "" } else { "return " };
                let _ = writeln!(
                    top_defs,
                    "static {ret_ty} {sym}(void) {{ {kw}__hoz_stub_{sym}(0, 0, 0, 0); }}"
                );
            }
            if is_noreturn_callee {
                let rhs = noreturn_macro_rhs(ret_ty);
                let _ = writeln!(callee_macros, "#define {sym}(...) {rhs}");
            } else {
                match exact_argc {
                    Some(0) => {
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}() __hoz_stub_{sym}(0, 0, 0, 0)"
                        );
                    }
                    Some(1) => {
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}(_a0) __hoz_stub_{sym}(__hoz_zarg(_a0), 0, 0, 0)"
                        );
                    }
                    Some(2) => {
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}(_a0, _a1) __hoz_stub_{sym}(__hoz_zarg(_a0), __hoz_zarg(_a1), 0, 0)"
                        );
                    }
                    Some(3) => {
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}(_a0, _a1, _a2) __hoz_stub_{sym}(__hoz_zarg(_a0), __hoz_zarg(_a1), __hoz_zarg(_a2), 0)"
                        );
                    }
                    Some(_) => {
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}(_a0, _a1, _a2, _a3) __hoz_stub_{sym}(__hoz_zarg(_a0), __hoz_zarg(_a1), __hoz_zarg(_a2), __hoz_zarg(_a3))"
                        );
                    }
                    None => {
                        let kw = if is_void { "" } else { "return " };
                        let _ = writeln!(
                            top_defs,
                            "static {ret_ty} __hoz_vstub_{sym}(int _n, ...) {{ (void)_n; {kw}__hoz_stub_{sym}(0, 0, 0, 0); }}"
                        );
                        let _ = writeln!(
                            callee_macros,
                            "#define {sym}(...) __hoz_vstub_{sym}(0, ##__VA_ARGS__)"
                        );
                    }
                }
            }
            if !is_unmodeled {
                zir_stubs.push(ZirCalleeStub {
                    sym: sym.clone(),
                    ret_ty: ret_ty.clone(),
                    id,
                    arity,
                    vas,
                    is_noreturn: is_noreturn_callee,
                });
            }
        }
    }

    if !native_mode {
        for (sym, macro_rhs) in [
            ("malloc", "hoz_libc_malloc"),
            ("calloc", "hoz_libc_calloc"),
            ("realloc", "hoz_libc_realloc"),
            ("free", "hoz_libc_free"),
            ("strdup", "hoz_libc_strdup"),
        ] {
            if !weak_decls.contains_key(sym) && has_bare_symbol_ref(&body_buf, sym) {
                let _ = writeln!(callee_macros, "#define {sym} {macro_rhs}");
            }
        }
    }

    let (rvv_defs, unsupported_rvv) =
        zeus_decompiler::export_c::runtime_helpers::rvv_helpers_for_c_source(&body_buf);
    if !rvv_defs.is_empty() {
        top_defs.push_str(&rvv_defs);
    }
    for name in unsupported_rvv {
        has_unmodeled_intrinsic = true;
        let _ = writeln!(callee_macros, "#define {name}(...) ((int64_t)0)");
    }

    let entry_sym = if native_mode || is_c_header_fn_name(&sig.fn_sym) {
        let (replaced, did_replace) =
            replace_c_ident_outside_strings(&body_buf, &sig.fn_sym, "hoz_cand_entry");
        if did_replace {
            body_buf = replaced;
            "hoz_cand_entry".to_owned()
        } else {
            sig.fn_sym.clone()
        }
    } else {
        sig.fn_sym.clone()
    };

    let mut cand_src = String::with_capacity(
        C_CAND_PREAMBLE.len() + top_defs.len() + callee_macros.len() + body_buf.len() + 512,
    );
    cand_src.push_str(C_CAND_PREAMBLE);
    if !native_mode {
        cand_src.push_str(C_ZIR_STUB_MACROS);
    }
    cand_src.push_str(&top_defs);
    cand_src.push_str(&callee_macros);
    cand_src.push_str(&body_buf);

    let bin_va_range = analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.address >= 0x10000 && s.size > 0)
        .fold(None::<(u64, u64)>, |acc, s| {
            let end = s.address.saturating_add(s.size);
            Some(match acc {
                None => (s.address, end),
                Some((lo, hi)) => (lo.min(s.address), hi.max(end)),
            })
        });
    PreparedCand {
        cand_src,
        entry_sym,
        native_binds,
        native_global_binds,
        zir_stubs,
        has_unmodeled_intrinsic,
        bin_va_range,
    }
}

const C_ZIR_RUNTIME_HELPERS: &str = r#"static uint8_t hoz_bump[65536] __attribute__((aligned(16)));
static size_t hoz_bump_cur=0;
static uint64_t hoz_trace_hash=0xcbf29ce484222325ULL;
static uint64_t hoz_norm_trace_arg(uint64_t v,uint64_t ab,uint64_t bb){
if(v>=ab&&v<ab+32ULL*512ULL)return 0xCAFE000000000000ULL|(v-ab);
if(v>=bb&&v<bb+65536ULL)return 0xBEEF000000000000ULL|(v-bb);
if(hoz_stack_anchor>0x40000ULL&&v>=hoz_stack_anchor-0x40000ULL&&v<=hoz_stack_anchor+0x40000ULL)return 0x57AC000000000000ULL;
if(hoz_stack_anchor==0&&ab>0x20000ULL&&v>=ab-0x20000ULL&&v<=ab+0x20000ULL)return 0x57AC000000000000ULL;
if(v>=0x10000ULL&&hoz_bin_hi>hoz_bin_lo&&v>=hoz_bin_lo&&v<hoz_bin_hi)return 0xDA7A000000000000ULL;
if(bb>0x1000000ULL&&v>=bb-0x1000000ULL&&v<=bb+0x1000000ULL)return 0xDA7A000000000000ULL;
return v;
}
static void hoz_record_stub(uint64_t id,int ar,uintptr_t a0,uintptr_t a1,uintptr_t a2,uintptr_t a3,uint64_t ab){
uint64_t bb=(uint64_t)(uintptr_t)hoz_bump;hoz_trace_hash=hoz_fnv1a_64((const uint8_t *)&id,8,hoz_trace_hash);
uintptr_t vals[4]={a0,a1,a2,a3};
for(int i=0;i<ar&&i<4;i++){uint64_t nw=hoz_norm_trace_arg((uint64_t)vals[i],ab,bb);hoz_trace_hash=hoz_fnv1a_64((const uint8_t *)&nw,8,hoz_trace_hash);}
}
void *hoz_libc_malloc(size_t n){size_t a=(n<16?16:n+15)&~(size_t)15;if(hoz_bump_cur+a>sizeof(hoz_bump))return NULL;void *p=&hoz_bump[hoz_bump_cur];hoz_bump_cur+=a;return p;}
void *hoz_libc_calloc(size_t a,size_t b){size_t t=a*b;if(t>sizeof(hoz_bump))return NULL;void *p=hoz_libc_malloc(t);if(p&&t>0)memset(p,0,t);return p;}
void *hoz_libc_realloc(void *op,size_t n){void *p=hoz_libc_malloc(n);if(!p||!op||n==0)return p;uint64_t addr=(uint64_t)(uintptr_t)op;uint64_t bb=(uint64_t)(uintptr_t)hoz_bump;size_t avail=0;if(addr>=bb&&addr<bb+sizeof(hoz_bump)){avail=(size_t)((bb+sizeof(hoz_bump))-addr);}else if(hoz_cur_arena_base!=0&&addr>=hoz_cur_arena_base&&addr<hoz_cur_arena_base+32ULL*512ULL){avail=(size_t)((hoz_cur_arena_base+32ULL*512ULL)-addr);}if(avail>0){size_t cp=n>4096?4096:n;if(cp>avail)cp=avail;memcpy(p,op,cp);}return p;}
void hoz_libc_free(void *p){(void)p;}
char *hoz_libc_strdup(const char *s){size_t l=strlen(s)+1;char *p=(char *)hoz_libc_malloc(l);if(p)memcpy(p,s,l);return p;}
uintptr_t hoz_libc_RtlFillMemory(void *d,size_t n,int c){memset(d,c&0xff,n);return(uintptr_t)d;}
void hoz_libc_bzero(void *d,size_t n){memset(d,0,n);}
uintptr_t hoz_libc_GetProcessHeap(void){return(uintptr_t)0xCAFEBEEFULL;}
void *hoz_libc_HeapAlloc(uintptr_t h,uint32_t f,size_t n){(void)h;return(f&8u)?hoz_libc_calloc(1,n):hoz_libc_malloc(n);}
int hoz_libc_HeapFree(uintptr_t h,uint32_t f,void *p){(void)h;(void)f;(void)p;return 1;}
static int32_t hoz_errno_val=0;
void *hoz_libc_errno_location(void){return &hoz_errno_val;}
static int32_t hoz_tbl_up[256],hoz_tbl_lo[256];
static const int32_t *hoz_ptr_up=NULL,*hoz_ptr_lo=NULL;
static void *hoz_ctype_init(const int32_t **slot,int32_t *t,int lo,int hi,int d){if(!*slot){for(int i=0;i<256;i++)t[i]=(i>=lo&&i<=hi)?(i+d):i;*slot=t;}return(void *)slot;}
void *hoz_libc_ctype_toupper_loc(void){return hoz_ctype_init(&hoz_ptr_up,hoz_tbl_up,'a','z','A'-'a');}
void *hoz_libc_ctype_tolower_loc(void){return hoz_ctype_init(&hoz_ptr_lo,hoz_tbl_lo,'A','Z','a'-'A');}
"#;

fn build_c_call_parts(sig: &ParsedSignature, callee_expr: &str) -> (String, String, [u32; 4]) {
    let proto = if sig.params.is_empty() {
        "void".to_owned()
    } else {
        sig.params.join(", ")
    };
    let mut call_expr = String::with_capacity(64);
    call_expr.push_str(callee_expr);
    call_expr.push('(');
    let mut masks = [0u32; 4];
    for (p, ty) in sig.params.iter().enumerate() {
        if p > 0 {
            call_expr.push_str(", ");
        }
        match sig.param_kinds[p] {
            ParamKind::Ptr => {
                if p < MAX_CERTIFY_ARITY {
                    masks[0] |= 1u32 << p;
                }
                let _ = write!(call_expr, "(({ty})(uintptr_t)args[{p}])");
            }
            ParamKind::FnPtr => {
                if p < MAX_CERTIFY_ARITY {
                    masks[1] |= 1u32 << p;
                }
                call_expr.push_str("((fn_ptr_t)0)");
            }
            ParamKind::Float32 => {
                if p < MAX_CERTIFY_ARITY {
                    masks[2] |= 1u32 << p;
                }
                let _ = write!(call_expr, "hoz_bits_to_f32((uint32_t)args[{p}])");
            }
            ParamKind::Float64 => {
                if p < MAX_CERTIFY_ARITY {
                    masks[3] |= 1u32 << p;
                }
                let _ = write!(call_expr, "hoz_bits_to_f64(args[{p}])");
            }
            ParamKind::Int => {
                let _ = write!(call_expr, "(({ty})args[{p}])");
            }
        }
    }
    call_expr.push(')');
    let call_stmt = match sig.ret_kind {
        ReturnKind::Void => {
            call_expr.push(';');
            call_expr
        }
        ReturnKind::Float32 => format!(
            "{{ float _fr = {call_expr}; raw_ret = (uint64_t)hoz_canon_f32(hoz_f32_to_bits(_fr)); }}"
        ),
        ReturnKind::Float64 => format!(
            "{{ double _dr = {call_expr}; raw_ret = hoz_canon_f64(hoz_f64_to_bits(_dr)); }}"
        ),
        ReturnKind::Ptr => format!("raw_ret = (uint64_t)(uintptr_t)({call_expr});"),
        ReturnKind::Int => format!("raw_ret = (uint64_t)({call_expr});"),
    };
    (proto, call_stmt, masks)
}

fn build_runner_cmd(bin_path: &Path, qemu: Option<QemuExecConfig>) -> Command {
    if let Some(q) = qemu {
        let mut c = Command::new(q.emulator);
        if Path::new(q.sysroot).is_dir() {
            c.args(["-L", q.sysroot]);
        }
        c.arg(bin_path);
        c
    } else {
        Command::new(bin_path)
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_and_parse_runner(
    bin_path: &Path,
    args: &[&str],
    qemu: Option<QemuExecConfig>,
    dir: &Path,
    tag: &str,
    timeout: Duration,
    count: usize,
    sig: &ParsedSignature,
    timeout_is_trap: bool,
) -> Result<Vec<Option<VecRun>>, String> {
    let mut cmd = build_runner_cmd(bin_path, qemu);
    if !args.is_empty() {
        cmd.args(args);
    }
    let mut parsed = match run_command_with_timeout(&mut cmd, dir, tag, timeout) {
        Ok(run) => {
            if !timeout_is_trap && !run.success && run.stdout.is_empty() {
                return Err(String::new());
            }
            let mut p = parse_runner_stdout(&run.stdout, count);
            if timeout_is_trap && !run.success {
                for slot in &mut p {
                    if slot.is_none() {
                        *slot = Some(VecRun::Trap);
                    }
                }
            }
            p
        }
        Err(e) if timeout_is_trap && e.contains("timed out") => vec![Some(VecRun::Trap); count],
        Err(e) => return Err(e),
    };
    if !sig.ret_is_ptr {
        for item in parsed.iter_mut().flatten() {
            if let VecRun::Ok { ret, .. } = item {
                *ret = mask_for_bits(sig.ret_bits, *ret);
            }
        }
    }
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
fn build_c_driver_src(
    sig: &ParsedSignature,
    graph: &PointerGraph,
    count: usize,
    is_qemu: bool,
    is_static_elf: bool,
    is_thumb: bool,
    fp_oracle: Option<(&str, u64)>,
    entry_sym: &str,
    native_binds: Option<(&str, &[NativeCalleeBind], &[NativeGlobalBind])>,
    zir_stubs: &[ZirCalleeStub],
    target_va: Option<u64>,
    bin_va_range: Option<(u64, u64)>,
) -> String {
    let callee_expr = if fp_oracle.is_some() {
        "((hoz_fp_fn_t)fn_addr)"
    } else {
        entry_sym
    };
    let (proto, call_stmt, [ptr_mask, fn_ptr_mask, f32_mask, f64_mask]) =
        build_c_call_parts(sig, callee_expr);
    let qflag = i32::from(is_qemu);
    let is_zir_mode = fp_oracle.is_none() && native_binds.is_none();
    let has_dl = fp_oracle.is_some() || native_binds.is_some();

    let mut s = String::with_capacity(8192);
    if fp_oracle.is_some() {
        s.push_str(NATIVE_ORACLE_C);
        s.push_str(SANDBOX_HELPERS_C);
        s.push_str("#define HOZ_BUMP_SIZE 1048576ULL\n");
        s.push_str(C_VECTOR_SEED_HELPERS);
        s.push_str(C_DL_PHDR_HELPER);
        s.push_str(C_NATIVE_LIBC_INTERPOSE);
        let _ = writeln!(
            s,
            "typedef uintptr_t (*fn_ptr_t)();\ntypedef {} (*hoz_fp_fn_t)({proto});",
            sig.ret_ty
        );
    } else {
        s.push_str(
            "#define _GNU_SOURCE\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <setjmp.h>\n#include <signal.h>\n#include <unistd.h>\ntypedef uintptr_t (*fn_ptr_t)();\n",
        );
        if let Some((_, binds, gbinds)) = native_binds {
            s.push_str("#include <dlfcn.h>\n#include <elf.h>\n#include <link.h>\n");
            for b in binds {
                let _ = writeln!(s, "extern {} (*__hoz_real_{})();", b.ret_ty, b.sym);
            }
            for g in gbinds {
                if !g.sym.is_empty() {
                    let _ = writeln!(s, "extern uint8_t *__hoz_g_{};", g.sym);
                }
            }
        }
        let _ = writeln!(s, "extern {} {entry_sym}({proto});", sig.ret_ty);
        s.push_str(SANDBOX_HELPERS_C);
        if native_binds.is_some() {
            s.push_str("#define HOZ_BUMP_SIZE 1048576ULL\n");
        }
        s.push_str(C_VECTOR_SEED_HELPERS);
        if native_binds.is_some() {
            s.push_str(C_DL_PHDR_HELPER);
            s.push_str(C_NATIVE_LIBC_INTERPOSE);
        } else {
            let (blo, bhi) = bin_va_range.unwrap_or((0, 0));
            let _ = writeln!(
                s,
                "static uint64_t hoz_cur_arena_base = 0;\nstatic uint64_t hoz_bin_lo = 0x{blo:X}ULL, hoz_bin_hi = 0x{bhi:X}ULL;"
            );
            s.push_str(C_ZIR_RUNTIME_HELPERS);
            for st in zir_stubs {
                let ret_line = match st.ret_ty.as_str() {
                    "void" => "",
                    "void *" => "    return NULL;\n",
                    _ => "    return 0;\n",
                };
                let _ = writeln!(
                    s,
                    "{0} __hoz_stub_{1}(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {{\n    hoz_record_stub(0x{2:X}ULL, {3}, a0, a1, a2, a3, hoz_cur_arena_base);\n{ret_line}}}",
                    st.ret_ty, st.sym, st.id, st.arity
                );
            }
        }
    }

    s.push_str("static int hoz_run_child(void) {\n    setvbuf(stdout, NULL, _IONBF, 0);\n    setvbuf(stderr, NULL, _IONBF, 0);\n#ifdef __linux__\n    if (hoz_apply_rlimits((rlim_t)(512ULL * 1024ULL * 1024ULL)) != 0) return 4;\n");
    if has_dl {
        let _ = writeln!(
            s,
            "    hoz_init_runtime_anchors();\n    if (hoz_install_dlopen_seccomp({qflag}) != 0) return 4;\n    hoz_interpose_init();"
        );
    }
    s.push_str("#endif\n");
    let ghash_spec = native_binds
        .map(|(_, _, gbinds)| global_hash_spec(gbinds))
        .unwrap_or_default();
    let thumb_bit = if is_thumb { " | (uintptr_t)1u" } else { "" };
    if let Some((so_lit, va)) = fp_oracle {
        if is_static_elf {
            let _ = writeln!(
                s,
                "    struct hoz_phdr_ctx ctx = {{ \"{so_lit}\", 0, 0, 0, 0 }};\n    if (hoz_load_static_elf(\"{so_lit}\", &ctx) != NULL) return 2;\n    uintptr_t fn_addr = (uintptr_t)(ctx.base + 0x{va:X}ULL){thumb_bit};"
            );
        } else {
            let _ = writeln!(
                s,
                "    void *h = dlopen(\"{so_lit}\", RTLD_NOW | RTLD_LOCAL);\n    if (!h) return 2;\n    struct hoz_phdr_ctx ctx = {{ \"{so_lit}\", 0, 0, 0, 0 }};\n    dl_iterate_phdr(hoz_phdr_cb, &ctx);\n    if (!ctx.found) return 2;\n    hoz_refresh_dso_anchors(\"{so_lit}\");\n    uintptr_t fn_addr = (uintptr_t)(ctx.base + 0x{va:X}ULL){thumb_bit};"
            );
        }
    } else if let Some((so_lit, binds, gbinds)) = native_binds {
        if is_static_elf {
            let _ = writeln!(
                s,
                "    void *hoz_dl = NULL;\n    struct hoz_phdr_ctx hoz_ctx = {{ \"{so_lit}\", 0, 0, 0, 0 }};\n    if (hoz_load_static_elf(\"{so_lit}\", &hoz_ctx) != NULL) return 2;"
            );
        } else {
            let _ = writeln!(
                s,
                "    void *hoz_dl = dlopen(\"{so_lit}\", RTLD_NOW | RTLD_LOCAL);\n    struct hoz_phdr_ctx hoz_ctx = {{ \"{so_lit}\", 0, 0, 0, 0 }};\n    if (hoz_dl) {{ dl_iterate_phdr(hoz_phdr_cb, &hoz_ctx); hoz_refresh_dso_anchors(\"{so_lit}\"); }}"
            );
        }
        if entry_sym == "hoz_cand_entry"
            && let Some(tva) = target_va
        {
            let _ = writeln!(
                s,
                "    if (hoz_ctx.found) {{ hoz_self_cand_addr = (uint64_t)(uintptr_t)&hoz_cand_entry; hoz_self_target_addr = (uint64_t)(hoz_ctx.base + 0x{tva:X}ULL){thumb_bit}; }}"
            );
        }
        for b in binds {
            if let Some(va) = b.va {
                let c_thumb = if b.is_thumb { " | (uintptr_t)1u" } else { "" };
                let _ = writeln!(
                    s,
                    "    if (hoz_ctx.found) __hoz_real_{0} = ({1}(*)())((uintptr_t)(hoz_ctx.base + 0x{2:X}ULL){c_thumb});",
                    b.sym, b.ret_ty, va
                );
            } else if matches!(
                b.sym.as_str(),
                "malloc"
                    | "calloc"
                    | "realloc"
                    | "free"
                    | "dup"
                    | "close"
                    | "lseek"
                    | "ftruncate"
                    | "getpwnam"
                    | "getgrnam"
                    | "getservbyname"
            ) {
                let _ = writeln!(s, "    __hoz_real_{0} = ({1}(*)()){0};", b.sym, b.ret_ty);
            } else {
                let _ = writeln!(
                    s,
                    "    if (hoz_dl) __hoz_real_{0} = ({1}(*)())dlsym(hoz_dl, \"{0}\");",
                    b.sym, b.ret_ty
                );
            }
        }
        for g in gbinds {
            if !g.sym.is_empty() {
                let _ = writeln!(
                    s,
                    "    if (hoz_ctx.found) __hoz_g_{0} = (uint8_t *)(uintptr_t)(hoz_ctx.base + 0x{1:X}ULL);",
                    g.sym, g.va
                );
            }
        }
        if !ghash_spec.is_empty() {
            let _ = writeln!(
                s,
                "    struct hoz_ghash_entry {{ uint8_t *ptr; size_t len; uint8_t saved[256]; }};\n    struct hoz_ghash_entry ghash[32]; int nghash = 0;\n    if (hoz_ctx.found) {{ const char *gp = \"{ghash_spec}\"; while (*gp && nghash < 32) {{ char *e1 = NULL, *e2 = NULL; unsigned long long gva = strtoull(gp, &e1, 16); if (!e1 || *e1 != ':') break; unsigned long gln = strtoul(e1 + 1, &e2, 10); if (gln > 256) gln = 256; if (gln > 0) {{ ghash[nghash].ptr = (uint8_t *)(uintptr_t)(hoz_ctx.base + gva); ghash[nghash].len = (size_t)gln; memcpy(ghash[nghash].saved, ghash[nghash].ptr, (size_t)gln); nghash++; }} gp = (e2 && *e2 == ',') ? e2 + 1 : \"\"; }} }}"
            );
        }
    }
    let _ = writeln!(
        s,
        "    hoz_install_trap_signals();\n#ifdef __linux__\n    if (hoz_install_compute_seccomp({qflag}) != 0) return 4;\n#endif\n    uint8_t arena_stack[32][512] __attribute__((aligned(16)));\n    hoz_stack_anchor = (uint64_t)(uintptr_t)&arena_stack[0][0];\n    uint8_t (*arena)[512] = arena_stack;\n#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)\n    void *amap = mmap((void *)0x20010000ULL, sizeof(arena_stack), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);\n    if (amap != MAP_FAILED) arena = (uint8_t (*)[512])amap;\n#endif\n    uint64_t arena_base = (uint64_t)(uintptr_t)&arena[0][0];\n    uint32_t active_slots = 0x{:x}u;\n    for (int k = 0; k < {count}; k++) {{\n        uint64_t args[8] = {{0}};\n        hoz_prep_vec(k, arena, active_slots, 0x{:x}u, \"{}\", 0x{ptr_mask:x}u, 0x{fn_ptr_mask:x}u, 0x{f32_mask:x}u, 0x{f64_mask:x}u, 0x{:x}u, 0x{:x}u, \"{}\", args);",
        graph.active_slots,
        graph.str_slot_mask,
        graph.edge_spec(),
        graph.null_root_mask,
        graph.nonzero_scalar_mask,
        graph.precond_spec(),
    );
    if !ghash_spec.is_empty() {
        s.push_str(
            "        for (int gi = 0; gi < nghash; gi++) memcpy(ghash[gi].ptr, ghash[gi].saved, ghash[gi].len);\n",
        );
    }
    if is_zir_mode {
        s.push_str("        hoz_bump_cur = 0; hoz_errno_val = 0; hoz_trace_hash = 0xcbf29ce484222325ULL; hoz_cur_arena_base = arena_base;\n");
    } else {
        s.push_str("        hoz_bump_cur = (hoz_bump_cur + 15) & ~(size_t)15; hoz_bump_vec_start = hoz_bump_cur;\n");
    }
    if has_dl {
        let restore_on_trap = if !ghash_spec.is_empty() {
            " for (int gi = 0; gi < nghash; gi++) memcpy(ghash[gi].ptr, ghash[gi].saved, ghash[gi].len);"
        } else {
            ""
        };
        let _ = writeln!(
            s,
            "        if (sigsetjmp(hoz_jmp, 1) != 0) {{ hoz_jmp_armed = 0; hoz_interpose_active = 0; alarm(0);{restore_on_trap} printf(\"TRAP %d\\n\", k); fflush(stdout); continue; }}\n        hoz_interpose_active = 1;\n        hoz_jmp_armed = 1;\n        alarm(1);\n        uint64_t raw_ret = 0;\n        {call_stmt}\n        alarm(0);\n        hoz_jmp_armed = 0;\n        hoz_interpose_active = 0;\n        uint64_t bump_base = (uint64_t)(uintptr_t)&hoz_bump[hoz_bump_vec_start];"
        );
    } else {
        let _ = writeln!(
            s,
            "        if (sigsetjmp(hoz_jmp, 1) != 0) {{ hoz_jmp_armed = 0; alarm(0); printf(\"TRAP %d\\n\", k); fflush(stdout); continue; }}\n        hoz_jmp_armed = 1;\n        alarm(1);\n        uint64_t raw_ret = 0;\n        {call_stmt}\n        alarm(0);\n        hoz_jmp_armed = 0;\n        uint64_t bump_base = {};",
            if is_zir_mode {
                "(uint64_t)(uintptr_t)hoz_bump"
            } else {
                "0"
            }
        );
    }
    let (norm_sb, norm_se) = if native_binds.is_some() {
        ("hoz_ctx.map_start", "hoz_ctx.end")
    } else if fp_oracle.is_some() {
        ("ctx.map_start", "ctx.end")
    } else {
        ("0", "0")
    };
    let _ = writeln!(
        s,
        "        uint64_t buf_hash = hoz_hash_arena_ex(arena, active_slots, arena_base, bump_base, {norm_sb}, {norm_se}, 0xcbf29ce484222325ULL);"
    );
    if !ghash_spec.is_empty() {
        let _ = writeln!(
            s,
            "        for (int gi = 0; gi < nghash; gi++) {{ for (size_t o = 0; o + 8 <= ghash[gi].len; o += 8) {{ uint64_t w = 0; memcpy(&w, ghash[gi].ptr + o, 8); w = hoz_norm_ptr_ex(w, arena_base, bump_base, {norm_sb}, {norm_se}); buf_hash = hoz_fnv1a_64((const uint8_t *)&w, 8, buf_hash); }} size_t rem = ghash[gi].len & 7u; if (rem) buf_hash = hoz_fnv1a_64(ghash[gi].ptr + (ghash[gi].len - rem), rem, buf_hash); memcpy(ghash[gi].ptr, ghash[gi].saved, ghash[gi].len); }}"
        );
    }
    if is_zir_mode && !zir_stubs.is_empty() {
        s.push_str(
            "        buf_hash = hoz_fnv1a_64((const uint8_t *)&hoz_trace_hash, 8, buf_hash);\n",
        );
    }
    let _ = writeln!(
        s,
        "        if ({} && raw_ret != 0) raw_ret = hoz_norm_ptr_ex(raw_ret, arena_base, bump_base, {norm_sb}, {norm_se});\n        printf(\"OK %d %016llx %016llx\\n\", k, (unsigned long long)raw_ret, (unsigned long long)buf_hash);\n        fflush(stdout);\n    }}\n    return 0;\n}}\nint main(void) {{ HOZ_FORK_RUN(hoz_run_child()); }}",
        i32::from(sig.ret_is_ptr || (sig.ret_kind == ReturnKind::Int && sig.ret_bits == 64)),
    );
    s
}

fn compile_and_run_c(
    prepared: &PreparedCand,
    sig: &ParsedSignature,
    graph: &PointerGraph,
    count: usize,
    native_runner: Option<&NativeOracleRunner>,
    timeout: Duration,
    target_va: Option<u64>,
) -> Result<Vec<Option<VecRun>>, String> {
    if let Some(runner) = native_runner
        && let Some(triple) = runner.clang_mips_target
    {
        return compile_and_run_c_mips_freestanding(
            prepared, sig, graph, count, runner, triple, timeout,
        );
    }
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let cand_c = dir.path().join("cand.c");
    let cand_o = dir.path().join("cand.o");
    std::fs::write(&cand_c, &prepared.cand_src).map_err(|e| e.to_string())?;

    let compiler = native_runner.map_or("cc", |r| r.compiler);
    let mut comp_cmd = Command::new(compiler);
    comp_cmd.args([
        "-std=gnu11",
        "-O1",
        "-ftrivial-auto-var-init=zero",
        "-c",
        cand_c.to_str().unwrap_or_default(),
        "-o",
        cand_o.to_str().unwrap_or_default(),
    ]);
    let comp = run_command_with_timeout(&mut comp_cmd, dir.path(), "cand_cc", timeout)?;
    if !comp.success {
        return Err(extract_primary_compiler_error(&comp.stderr));
    }

    let qemu = native_runner.and_then(|r| r.qemu);
    let is_qemu = qemu.is_some();
    let is_static_elf = native_runner.is_some_and(|r| r.is_static_elf);
    let is_thumb = native_runner.is_some_and(|r| r.is_thumb);
    let native_binds = native_runner.map(|r| {
        (
            r.so_path.to_str().unwrap_or_default(),
            prepared.native_binds.as_slice(),
            prepared.native_global_binds.as_slice(),
        )
    });
    let driver_src = build_c_driver_src(
        sig,
        graph,
        count,
        is_qemu,
        is_static_elf,
        is_thumb,
        None,
        &prepared.entry_sym,
        native_binds,
        &prepared.zir_stubs,
        target_va,
        prepared.bin_va_range,
    );

    let drv_c = dir.path().join("driver.c");
    let drv_bin = dir.path().join("driver");
    std::fs::write(&drv_c, driver_src).map_err(|e| e.to_string())?;

    let mut link_args = vec!["-std=gnu11", "-O1", "-fno-builtin"];
    if is_static_elf {
        link_args.push("-fPIE");
        link_args.push("-pie");
    }
    link_args.extend([
        drv_c.to_str().unwrap_or_default(),
        cand_o.to_str().unwrap_or_default(),
        "-lm",
    ]);
    if native_runner.is_some() {
        link_args.push("-rdynamic");
        link_args.push("-ldl");
    }
    link_args.extend(["-o", drv_bin.to_str().unwrap_or_default()]);
    let mut link_cmd = Command::new(compiler);
    link_cmd.args(link_args);
    let link = run_command_with_timeout(&mut link_cmd, dir.path(), "drv_link", timeout)?;
    if !link.success {
        return Err(extract_primary_compiler_error(&link.stderr));
    }

    exec_and_parse_runner(
        &drv_bin,
        &[],
        qemu,
        dir.path(),
        "drv_run",
        timeout,
        count,
        sig,
        true,
    )
}

fn compile_and_run_c_mips_freestanding(
    prepared: &PreparedCand,
    sig: &ParsedSignature,
    graph: &PointerGraph,
    count: usize,
    runner: &NativeOracleRunner,
    triple: &'static str,
    timeout: Duration,
) -> Result<Vec<Option<VecRun>>, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let inc_dir = dir.path().join("mips_inc");
    std::fs::create_dir_all(&inc_dir).map_err(|e| e.to_string())?;
    write_mips_freestanding_headers(&inc_dir)?;
    let cand_c = dir.path().join("cand.c");
    let cand_o = dir.path().join("cand.o");
    std::fs::write(&cand_c, &prepared.cand_src).map_err(|e| e.to_string())?;
    let mut comp = Command::new("clang");
    comp.args([
        &format!("--target={triple}"),
        "-march=mips32r2",
        "-mabi=32",
        "-G",
        "0",
        "-fno-pic",
        "-mno-abicalls",
        "-ffreestanding",
        "-nostdinc",
        "-std=gnu11",
        "-O1",
        "-ftrivial-auto-var-init=zero",
        "-isystem",
        inc_dir.to_str().unwrap_or_default(),
        "-c",
        cand_c.to_str().unwrap_or_default(),
        "-o",
        cand_o.to_str().unwrap_or_default(),
    ]);
    let comp_out = run_command_with_timeout(&mut comp, dir.path(), "mips_cand_cc", timeout)?;
    if !comp_out.success {
        return Err(extract_primary_compiler_error(&comp_out.stderr));
    }

    let (proto, call_stmt, [ptr_mask, fn_ptr_mask, f32_mask, f64_mask]) =
        build_c_call_parts(sig, &prepared.entry_sym);
    let so_lit = runner.so_path.to_str().unwrap_or_default();
    let ghash_spec = global_hash_spec(&prepared.native_global_binds);
    let mut drv = String::with_capacity(8192);
    drv.push_str(C_MIPS_FREESTANDING_RT_C);
    drv.push_str(C_VECTOR_SEED_HELPERS);
    for b in &prepared.native_binds {
        let _ = writeln!(drv, "extern {} (*__hoz_real_{})();", b.ret_ty, b.sym);
    }
    for g in &prepared.native_global_binds {
        if !g.sym.is_empty() {
            let _ = writeln!(drv, "extern uint8_t *__hoz_g_{};", g.sym);
        }
    }
    let _ = writeln!(
        drv,
        "extern {} {}({proto});",
        sig.ret_ty, prepared.entry_sym
    );
    let _ = writeln!(
        drv,
        "int hoz_mips_main(int argc, char **argv) {{ (void)argc; (void)argv;\n  struct hoz_phdr_ctx hoz_ctx = {{ \"{so_lit}\", 0, 0, 0, 0 }};\n  if (hoz_load_mips_elf(\"{so_lit}\", &hoz_ctx) != NULL) return 2;"
    );
    for b in &prepared.native_binds {
        if let Some(va) = b.va {
            let _ = writeln!(
                drv,
                "  __hoz_real_{0} = ({1}(*)())((uintptr_t)(hoz_ctx.base + 0x{2:X}ULL));",
                b.sym, b.ret_ty, va
            );
        }
    }
    for g in &prepared.native_global_binds {
        if !g.sym.is_empty() {
            let _ = writeln!(
                drv,
                "  __hoz_g_{0} = (uint8_t *)(uintptr_t)(hoz_ctx.base + 0x{1:X}ULL);",
                g.sym, g.va
            );
        }
    }
    let _ = writeln!(
        drv,
        "  uint8_t arena[32][512] __attribute__((aligned(16)));\n  uint64_t arena_base = (uint64_t)(uintptr_t)&arena[0][0];\n  hoz_stack_anchor = arena_base;\n  for (int k = 0; k < {count}; k++) {{\n    uint64_t args[8] = {{0}};\n    hoz_prep_vec(k, arena, 0x{:x}u, 0x{:x}u, \"{}\", 0x{ptr_mask:x}u, 0x{fn_ptr_mask:x}u, 0x{f32_mask:x}u, 0x{f64_mask:x}u, 0x{:x}u, 0x{:x}u, \"{}\", args);\n    long pid = hoz_sc0(4002);\n    if (pid == 0) {{\n      hoz_sc1(4027, 1);\n      uint64_t raw_ret = 0;\n      {call_stmt}\n      hoz_sc1(4027, 0);\n      uint64_t bump_base = (uint64_t)(uintptr_t)&hoz_bump[0];\n      uint64_t buf_hash = hoz_hash_arena_ex(arena, 0x{:x}u, arena_base, bump_base, hoz_ctx.map_start, hoz_ctx.end, 0xcbf29ce484222325ULL);\n      if ({} && raw_ret != 0) raw_ret = hoz_norm_ptr_ex(raw_ret, arena_base, bump_base, hoz_ctx.map_start, hoz_ctx.end);\n      hoz_print_ok(k, raw_ret, buf_hash);\n      hoz_sc1(4246, 0);\n    }}\n    int st = 0;\n    hoz_sc4(4007, pid, (long)&st, 0, 0);\n    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) hoz_print_trap(k);\n  }}\n  return 0;\n}}",
        graph.active_slots,
        graph.str_slot_mask,
        graph.edge_spec(),
        graph.null_root_mask,
        graph.nonzero_scalar_mask,
        graph.precond_spec(),
        graph.active_slots,
        i32::from(sig.ret_is_ptr || (sig.ret_kind == ReturnKind::Int && sig.ret_bits == 64)),
    );
    let _ = ghash_spec;
    let drv_c = dir.path().join("mips_drv.c");
    let drv_bin = dir.path().join("mips_drv");
    std::fs::write(&drv_c, drv).map_err(|e| e.to_string())?;
    let mut link = Command::new("clang");
    link.args([
        &format!("--target={triple}"),
        "-march=mips32r2",
        "-mabi=32",
        "-G",
        "0",
        "-fno-pic",
        "-mno-abicalls",
        "-ffreestanding",
        "-nostdinc",
        "-nostdlib",
        "-static",
        "-fuse-ld=lld",
        "-Wl,-e,_start",
        "-Wl,-Ttext=0x08000000",
        "-O1",
        "-isystem",
        inc_dir.to_str().unwrap_or_default(),
        drv_c.to_str().unwrap_or_default(),
        cand_o.to_str().unwrap_or_default(),
        "-o",
        drv_bin.to_str().unwrap_or_default(),
    ]);
    let link_out = run_command_with_timeout(&mut link, dir.path(), "mips_drv_link", timeout)?;
    if !link_out.success {
        return Err(extract_primary_compiler_error(&link_out.stderr));
    }
    exec_and_parse_runner(
        &drv_bin,
        &[],
        runner.qemu,
        dir.path(),
        "mips_drv_run",
        timeout,
        count,
        sig,
        true,
    )
}

fn run_native_oracle_fp(
    runner: &NativeOracleRunner,
    va: u64,
    is_thumb: bool,
    sig: &ParsedSignature,
    graph: &PointerGraph,
    count: usize,
    timeout: Duration,
) -> Option<Vec<Option<VecRun>>> {
    if runner.clang_mips_target.is_some() {
        return None;
    }
    let dir = tempfile::tempdir().ok()?;
    let src_path = dir.path().join("oracle_fp.c");
    let bin_path = dir.path().join("oracle_fp");
    let so_lit = runner.so_path.to_str().unwrap_or_default();
    let src = build_c_driver_src(
        sig,
        graph,
        count,
        runner.qemu.is_some(),
        runner.is_static_elf,
        is_thumb,
        Some((so_lit, va)),
        "",
        None,
        &[],
        Some(va),
        None,
    );
    std::fs::write(&src_path, src).ok()?;
    let mut comp = Command::new(runner.compiler);
    if runner.is_static_elf {
        comp.args(["-fPIE", "-pie"]);
    }
    comp.args([
        "-O1",
        "-fno-builtin",
        "-rdynamic",
        src_path.to_str().unwrap_or_default(),
        "-ldl",
        "-lm",
        "-o",
        bin_path.to_str().unwrap_or_default(),
    ]);
    let comp_out = run_command_with_timeout(&mut comp, dir.path(), "fp_cc", timeout).ok()?;
    if !comp_out.success {
        return None;
    }
    exec_and_parse_runner(
        &bin_path,
        &[],
        runner.qemu,
        dir.path(),
        "fp_run",
        timeout,
        count,
        sig,
        false,
    )
    .ok()
}

#[allow(clippy::too_many_arguments)]
fn run_native_oracle(
    runner: &NativeOracleRunner,
    va: u64,
    is_thumb: bool,
    sig: &ParsedSignature,
    graph: &PointerGraph,
    ghash_spec: &str,
    count: usize,
    timeout: Duration,
) -> Option<Vec<Option<VecRun>>> {
    if sig.has_float {
        return run_native_oracle_fp(runner, va, is_thumb, sig, graph, count, timeout);
    }
    let mut mask = 0u32;
    for (p, &is_ptr) in sig.param_is_ptr.iter().enumerate().take(MAX_CERTIFY_ARITY) {
        if is_ptr {
            mask |= 1u32 << p;
        }
    }
    let dir = tempfile::tempdir().ok()?;
    let packed = format!(
        "{va:x}\n{}\n{}\n{count}\n{mask:x}\n{:x}\n{:x}\n{}\n{}\n{:x}\n{}\n{:x}\n{}\n{}\n{}",
        sig.ret_bits,
        i32::from(sig.ret_is_ptr || (sig.ret_kind == ReturnKind::Int && sig.ret_bits == 64)),
        graph.active_slots,
        graph.null_root_mask,
        graph.edge_spec(),
        i32::from(runner.qemu.is_some()),
        graph.str_slot_mask,
        ghash_spec,
        graph.nonzero_scalar_mask,
        graph.precond_spec(),
        i32::from(runner.is_static_elf),
        i32::from(is_thumb),
    );
    let mut args = vec![runner.so_path.to_str().unwrap_or_default()];
    args.extend(packed.split('\n'));
    exec_and_parse_runner(
        &runner.bin_path,
        &args,
        runner.qemu,
        dir.path(),
        "native_run",
        timeout,
        count,
        sig,
        false,
    )
    .ok()
}

fn write_abi_word(
    emu: &mut ZirEmulator,
    addr: u64,
    val: u64,
    bits: u8,
    endian: zeus_core::arch::Endian,
) {
    match (bits, endian) {
        (32, zeus_core::arch::Endian::Little) => {
            emu.write_memory(addr, &(val as u32).to_le_bytes());
        }
        (32, zeus_core::arch::Endian::Big) => {
            emu.write_memory(addr, &(val as u32).to_be_bytes());
        }
        (_, zeus_core::arch::Endian::Little) => {
            emu.write_memory(addr, &val.to_le_bytes());
        }
        (_, zeus_core::arch::Endian::Big) => {
            emu.write_memory(addr, &val.to_be_bytes());
        }
    }
}

fn is_msvc_security_cookie_addr(analysis: &Analysis, target: u64) -> bool {
    if analysis.layout.architecture != Architecture::X86_64 {
        return false;
    }
    let mut resolved = target;
    let first = analysis.bytes_at(resolved, 5);
    if first.len() == 5 && first[0] == 0xE9 {
        let rel = i32::from_le_bytes([first[1], first[2], first[3], first[4]]);
        resolved = resolved.wrapping_add(5).wrapping_add(i64::from(rel) as u64);
    }
    let b = analysis.bytes_at(resolved, 24);
    b.len() >= 21
        && b[0..3] == [0x48, 0x3B, 0x0D]
        && b[7] == 0x75
        && b[9..13] == [0x48, 0xC1, 0xC1, 0x10]
        && ((b[13..18] == [0x66, 0xF7, 0xC1, 0xFF, 0xFF] && b[18] == 0x75 && b[20] == 0xC3)
            || (b[13..16] == [0x66, 0x85, 0xC9] && b[16] == 0x75 && b[18] == 0xC3))
}

#[allow(clippy::too_many_arguments)]
fn run_zir_oracle(
    analysis: &Analysis,
    va: u64,
    sig: &ParsedSignature,
    graph: &PointerGraph,
    zir_stubs: &[ZirCalleeStub],
    install_certify_stubs: bool,
    count: usize,
    steps: u64,
) -> OracleOutcome {
    let zir = lift_analysis_function(analysis, va)?;
    let zir_block_vas: Vec<u64> = zir.blocks.iter().map(|b| b.start_address).collect();
    if zir
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .any(|i| matches!(i.op, Op::Unimplemented))
    {
        return Err("unresolved_external_call_or_unlifted".into());
    }

    let arch = analysis.layout.architecture;
    let is_win64 = arch == Architecture::X86_64 && analysis.layout.format == "PE";
    let is_go = arch == Architecture::X86_64
        && analysis
            .layout
            .sections
            .iter()
            .any(|s| s.name == ".gopclntab");
    type CertifyAbiSpec = (
        &'static str,
        Option<&'static str>,
        &'static [&'static str],
        &'static [&'static str],
        Option<&'static str>,
        u8,
        u64,
    );
    let (sp_reg, lr_reg, arg_regs, fp_arg_regs, fp_ret_reg, word_bits, stack_arg_base): CertifyAbiSpec = match arch {
        Architecture::X86_64 if is_go => (
            "rsp",
            None,
            &["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10"],
            &[
                "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
            ],
            Some("xmm0"),
            64,
            0x8,
        ),
        Architecture::X86_64 if is_win64 => (
            "rsp",
            None,
            &["rcx", "rdx", "r8", "r9"],
            &["xmm0", "xmm1", "xmm2", "xmm3"],
            Some("xmm0"),
            64,
            0x28,
        ),
        Architecture::X86_64 => (
            "rsp",
            None,
            &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            &[
                "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
            ],
            Some("xmm0"),
            64,
            0x8,
        ),
        Architecture::X86 => ("esp", None, &[], &[], None, 32, 0x4),
        Architecture::Arm64 => (
            "sp",
            Some("x30"),
            &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            &["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"],
            Some("v0"),
            64,
            0x0,
        ),
        Architecture::Arm | Architecture::Thumb => (
            "sp",
            Some("lr"),
            &["r0", "r1", "r2", "r3"],
            &[],
            None,
            32,
            0x0,
        ),
        Architecture::RiscV64 => (
            "sp",
            Some("ra"),
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
            &[],
            None,
            64,
            0x0,
        ),
        Architecture::RiscV32 => (
            "sp",
            Some("ra"),
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
            &[],
            None,
            32,
            0x0,
        ),
        Architecture::Mips32 => (
            "$sp",
            Some("$ra"),
            &["$a0", "$a1", "$a2", "$a3"],
            &[],
            None,
            32,
            0x10,
        ),
        Architecture::Mips64 => (
            "$sp",
            Some("$ra"),
            &["$a0", "$a1", "$a2", "$a3"],
            &[],
            None,
            64,
            0x10,
        ),
        other => return Err(format!("unsupported_abi:{other:?}")),
    };
    let word_bytes = u64::from(word_bits / 8);
    let ret_sentinel = if word_bits == 32 {
        u64::from(SENTINEL_RET_PC as u32)
    } else {
        SENTINEL_RET_PC
    };

    let zir_pcs: Arc<BTreeSet<u64>> = Arc::new(
        zir.blocks
            .iter()
            .flat_map(|b| b.insns.iter().map(|i| i.address))
            .collect(),
    );
    let sec_ranges: Arc<Vec<(u64, u64)>> = Arc::new(
        analysis
            .layout
            .sections
            .iter()
            .filter(|s| {
                !s.executable
                    && s.address >= 0x10000
                    && !matches!(
                        s.name.as_str(),
                        ".dynstr" | ".strtab" | ".shstrtab" | ".dynsym" | ".symtab"
                    )
            })
            .map(|s| (s.address, s.address.saturating_add(s.size)))
            .collect(),
    );
    let fn_entries: Arc<BTreeSet<u64>> =
        Arc::new(analysis.functions.iter().map(|f| f.start).collect());

    // Precompute ELF GOT resolved data pointers (`g_16EF18` -> `sqlite3UpperToLower`).
    let mut got_data_seeds: Vec<(u64, u64)> = Vec::new();
    for (&got_va, imp) in &analysis.layout.elf_got_imports {
        let bare = imp.split('@').next().unwrap_or(imp);
        if let Some(target_va) = analysis.layout.symbols.iter().find_map(|s| {
            let sb = s.name.split('@').next().unwrap_or(&s.name);
            (s.kind != zeus_core::arch::SymbolKind::Import && sb == bare)
                .then_some(s.address)
                .flatten()
        }) && target_va != got_va
        {
            got_data_seeds.push((got_va, target_va));
        }
    }

    // Collect any stripped MSVC __security_check_cookie targets inside the function.
    let cookie_targets: Vec<u64> = zir
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter(|i| i.op == Op::Call)
        .filter_map(|i| i.inputs.first().map(|v| v.offset))
        .filter(|&t| is_msvc_security_cookie_addr(analysis, t))
        .collect();

    // Map any direct Call or out-of-function Branch/CBranch targets via display_name/symbols to zir_stubs.
    let mut extra_stub_targets: Vec<(usize, u64)> = Vec::new();
    for b in &zir.blocks {
        for insn in &b.insns {
            let tva = match insn.op {
                Op::Call | Op::Branch => insn.inputs.first().map(|v| v.offset),
                Op::CBranch => insn.inputs.get(1).map(|v| v.offset),
                _ => None,
            };
            let Some(tva) = tva else { continue };
            if tva == 0 || (insn.op != Op::Call && zir_block_vas.contains(&tva)) {
                continue;
            }
            let disp_bare = analysis
                .display_name(tva)
                .map(|d| d.split('@').next().unwrap_or(d));
            for (sidx, st) in zir_stubs.iter().enumerate() {
                if st.vas.contains(&tva) {
                    continue;
                }
                let matched = disp_bare
                    .is_some_and(|d| d == st.sym || zeus_decompiler::identifier(d) == st.sym)
                    || analysis.functions.iter().any(|f| {
                        let fb = f.name.split('@').next().unwrap_or(&f.name);
                        f.start == tva
                            && (fb == st.sym || zeus_decompiler::identifier(fb) == st.sym)
                    });
                if matched {
                    extra_stub_targets.push((sidx, tva));
                }
            }
        }
    }

    let has_ptrs = sig.param_is_ptr.iter().any(|&p| p);
    let mut outcomes = Vec::with_capacity(count);
    let mut covered_all = BTreeSet::new();

    for k in 0..count {
        let space =
            zeus_core::memory::AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
        let mut emu = ZirEmulator::new(arch, analysis.layout.endian)
            .with_code_endian(analysis.layout.code_endian())
            .with_address_space(space)
            .with_max_steps(steps);
        emu.set_track_edge_coverage(true);
        emu.enable_function_cache(true);
        emu.set_strict_memory_bounds(true);

        let sp_init = if arch == Architecture::X86_64 {
            0x5000_0008u64
        } else {
            0x5000_0000u64
        };
        emu.stack_base = sp_init;
        emu.set_reg(sp_reg, sp_init);
        emu.add_rw_region(ARENA_BASE..ARENA_BASE + ARENA_BYTES as u64);
        emu.add_rw_region(BUMP_BASE..BUMP_BASE + BUMP_LEN);
        emu.add_rw_region(TLS_BASE..TLS_BASE + 0x1000);
        let mut tls_init = [0u8; 256];
        tls_init[0x14..0x18].copy_from_slice(&TLS_CANARY_32.to_le_bytes());
        tls_init[0x28..0x30].copy_from_slice(&TLS_CANARY_64.to_le_bytes());
        emu.write_memory(TLS_BASE, &tls_init);
        if matches!(arch, Architecture::X86_64 | Architecture::X86) {
            emu.set_reg("fs_base", TLS_BASE);
            emu.set_reg("gs_base", TLS_BASE);
        }
        if is_go {
            emu.set_reg("r14", TLS_BASE);
        }
        emu.set_heap_bounds(BUMP_BASE, BUMP_BASE + BUMP_LEN);
        for &(got_va, target_va) in &got_data_seeds {
            write_abi_word(
                &mut emu,
                got_va,
                target_va,
                word_bits,
                analysis.layout.endian,
            );
        }
        if let Some(lr) = lr_reg {
            emu.set_reg(lr, ret_sentinel);
        } else {
            write_abi_word(
                &mut emu,
                sp_init,
                ret_sentinel,
                word_bits,
                analysis.layout.endian,
            );
        }

        let trace_hash = Arc::new(AtomicU64::new(FNV_OFFSET));
        if install_certify_stubs {
            emu.register_certify_libc_stubs(analysis);
            let format_str = analysis.layout.format;
            for (sidx, st) in zir_stubs.iter().enumerate() {
                let id = st.id;
                let arity = st.arity;
                let th = Arc::clone(&trace_hash);
                let sr = Arc::clone(&sec_ranges);
                let fe = Arc::clone(&fn_entries);
                let zpcs = Arc::clone(&zir_pcs);
                let (sidx, st) = (sidx, st);
                let _ = sidx;
                let stub_fn: zeus_dynamic::emu::CallStub = if st.is_noreturn {
                    let nr_sym = st.sym.clone();
                    Arc::new(move |e| {
                        let pc = e.cpu.pc;
                        e.trigger_check_fail(nr_sym.clone(), pc);
                        0
                    })
                } else {
                    Arc::new(move |e| {
                        if zpcs.contains(&e.cpu.pc) {
                            let mut acc = th.load(Ordering::Relaxed);
                            acc = fnv1a_64_step(&id.to_le_bytes(), acc);
                            for idx in 0..usize::from(arity) {
                                let raw_a = abi_arg_reg_for_layout(arch, format_str, idx)
                                    .map(|r| e.get_reg(r))
                                    .unwrap_or(0);
                                let norm_a = if (ARENA_BASE..ARENA_BASE + ARENA_BYTES as u64)
                                    .contains(&raw_a)
                                {
                                    NORM_PTR_TAG | (raw_a - ARENA_BASE)
                                } else if (BUMP_BASE..BUMP_BASE + BUMP_LEN).contains(&raw_a) {
                                    NORM_HEAP_TAG | (raw_a - BUMP_BASE)
                                } else if (sp_init.saturating_sub(0x20000)
                                    ..=sp_init.saturating_add(0x20000))
                                    .contains(&raw_a)
                                {
                                    0x57AC_0000_0000_0000
                                } else if (raw_a >= 0x10000
                                    && sr.iter().any(|&(s, e)| (s..e).contains(&raw_a)))
                                    || fe.contains(&raw_a)
                                {
                                    0xDA7A_0000_0000_0000
                                } else {
                                    raw_a
                                };
                                acc = fnv1a_64_step(&norm_a.to_le_bytes(), acc);
                            }
                            th.store(acc, Ordering::Relaxed);
                        }
                        0
                    })
                };
                for target_va in st.vas.iter().copied().chain(
                    extra_stub_targets
                        .iter()
                        .filter_map(|&(ei, eva)| (ei == sidx).then_some(eva)),
                ) {
                    if !emu.has_call_stub(target_va) {
                        emu.register_call_stub(target_va, Arc::clone(&stub_fn));
                        if analysis.layout.elf_got_imports.contains_key(&target_va)
                            && emu.read_memory(target_va, 8).iter().all(|&b| b == 0)
                        {
                            write_abi_word(
                                &mut emu,
                                target_va,
                                target_va,
                                word_bits,
                                analysis.layout.endian,
                            );
                        }
                    }
                }
            }
            for &ck_va in &cookie_targets {
                if !emu.has_call_stub(ck_va) {
                    emu.register_call_stub(ck_va, Arc::new(|e| e.get_reg("rax")));
                }
            }
        } else {
            emu.register_builtin_libc_stubs(analysis);
        }

        // Seed active arena slots (roots + depth 1 + depth 2) and wire pointer edges.
        for slot in 0..ARENA_SLOTS {
            if (graph.active_slots >> slot) & 1u32 != 0 {
                let addr = ARENA_BASE + (slot as u64) * (PTR_BUF_LEN as u64);
                let is_str = ((graph.str_slot_mask >> slot) & 1u32) != 0;
                let seed = rust_seed_buf(k, slot, is_str);
                emu.write_memory(addr, &seed);
            }
        }
        for edge in &graph.edges {
            let parent_addr = ARENA_BASE + u64::from(edge.parent_slot) * (PTR_BUF_LEN as u64);
            if edge.child_slot == 33 {
                emu.write_memory(parent_addr, &[0u8; PTR_BUF_LEN]);
                continue;
            }
            let child_addr = if edge.child_slot == 32 {
                0
            } else {
                ARENA_BASE + u64::from(edge.child_slot) * (PTR_BUF_LEN as u64)
            };
            write_abi_word(
                &mut emu,
                parent_addr + u64::from(edge.offset),
                child_addr,
                word_bits,
                analysis.layout.endian,
            );
        }
        for &(ps, off) in &graph.pos_i32_fields {
            let faddr = ARENA_BASE + u64::from(ps) * (PTR_BUF_LEN as u64) + u64::from(off);
            let bytes = emu.read_memory(faddr, 4);
            let cur = if bytes.len() == 4 {
                i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                0
            };
            if cur <= 0 {
                emu.write_memory(faddr, &1i32.to_le_bytes());
            }
        }

        let mut gp_idx = 0usize;
        let mut fp_idx = 0usize;
        let mut stack_idx = 0usize;
        for (p, &kind) in sig.param_kinds.iter().enumerate() {
            let val = match kind {
                ParamKind::Ptr => {
                    if k == 0 && ((graph.null_root_mask >> p) & 1u32) != 0 {
                        0
                    } else {
                        ARENA_BASE + (p as u64) * (PTR_BUF_LEN as u64)
                    }
                }
                ParamKind::FnPtr => 0,
                ParamKind::Float32 => u64::from(rust_seed_f32_bits(k, p)),
                ParamKind::Float64 => rust_seed_f64_bits(k, p),
                ParamKind::Int => {
                    let fixed = graph.fixed_scalars.iter().find(|&&(fp, _)| fp == p as u8);
                    let raw = if let Some(&(_, fv)) = fixed {
                        fv
                    } else {
                        let s = rust_seed_scalar(k, p, has_ptrs);
                        if ((graph.nonzero_scalar_mask >> p) & 1u32) != 0 && s == 0 {
                            1
                        } else {
                            s
                        }
                    };
                    match sig.params.get(p).map(String::as_str).map(str::trim) {
                        Some("int32_t" | "int" | "uint32_t" | "unsigned int" | "unsigned") => {
                            raw & 0xFFFF_FFFF
                        }
                        Some("int16_t" | "short" | "uint16_t" | "unsigned short") => raw & 0xFFFF,
                        Some(
                            "int8_t" | "signed char" | "uint8_t" | "unsigned char" | "char"
                            | "bool" | "_Bool",
                        ) => raw & 0xFF,
                        _ => raw,
                    }
                }
            };
            let is_fp = matches!(kind, ParamKind::Float32 | ParamKind::Float64);
            if is_win64 {
                if p < 4 {
                    let reg = if is_fp { fp_arg_regs[p] } else { arg_regs[p] };
                    emu.set_reg(reg, val);
                } else {
                    let stack_slot = sp_init + stack_arg_base + ((p - 4) as u64) * word_bytes;
                    write_abi_word(&mut emu, stack_slot, val, word_bits, analysis.layout.endian);
                }
            } else if is_fp {
                if fp_idx < fp_arg_regs.len() {
                    emu.set_reg(fp_arg_regs[fp_idx], val);
                    fp_idx += 1;
                } else {
                    let stack_slot = sp_init + stack_arg_base + (stack_idx as u64) * word_bytes;
                    write_abi_word(&mut emu, stack_slot, val, word_bits, analysis.layout.endian);
                    stack_idx += 1;
                }
            } else if gp_idx < arg_regs.len() {
                emu.set_reg(arg_regs[gp_idx], val);
                gp_idx += 1;
            } else {
                let stack_slot = sp_init + stack_arg_base + (stack_idx as u64) * word_bytes;
                write_abi_word(&mut emu, stack_slot, val, word_bits, analysis.layout.endian);
                stack_idx += 1;
            }
        }

        let res = match emu.run_with_analysis(analysis, va, 8) {
            Ok(r) => r,
            Err(_) => emu.run_function(&zir),
        };
        covered_all.extend(emu.covered_blocks().iter().copied());

        if res.unlifted_steps > 0 {
            outcomes.push(Some(VecRun::Trap));
            continue;
        }
        match res.stop_reason {
            EmuStopReason::Returned(raw_ret) => {
                let ret = match sig.ret_kind {
                    ReturnKind::Void => 0,
                    ReturnKind::Float32 => {
                        let raw_fp = fp_ret_reg.map_or(raw_ret, |r| emu.get_reg(r));
                        u64::from(canon_f32_bits(raw_fp as u32))
                    }
                    ReturnKind::Float64 => {
                        let raw_fp = fp_ret_reg.map_or(raw_ret, |r| emu.get_reg(r));
                        canon_f64_bits(raw_fp)
                    }
                    ReturnKind::Ptr => {
                        if raw_ret == 0 {
                            0
                        } else {
                            graph.normalize_ptr(raw_ret, ARENA_BASE, BUMP_BASE)
                        }
                    }
                    ReturnKind::Int => {
                        let norm = if sig.ret_bits == 64 && raw_ret != 0 {
                            graph.normalize_ptr(raw_ret, ARENA_BASE, BUMP_BASE)
                        } else {
                            raw_ret
                        };
                        mask_for_bits(sig.ret_bits, norm)
                    }
                };
                let mut buf_hash = FNV_OFFSET;
                for slot in 0..ARENA_SLOTS {
                    if (graph.active_slots >> slot) & 1u32 != 0 {
                        let base = ARENA_BASE + (slot as u64) * (PTR_BUF_LEN as u64);
                        let post = emu.read_memory(base, PTR_BUF_LEN);
                        for &chunk in post.as_chunks::<8>().0 {
                            let w = u64::from_le_bytes(chunk);
                            let nw = graph.normalize_ptr(w, ARENA_BASE, BUMP_BASE);
                            buf_hash = fnv1a_64_step(&nw.to_le_bytes(), buf_hash);
                        }
                    }
                }
                if install_certify_stubs && !zir_stubs.is_empty() {
                    let th = trace_hash.load(Ordering::Relaxed);
                    buf_hash = fnv1a_64_step(&th.to_le_bytes(), buf_hash);
                }
                outcomes.push(Some(VecRun::Ok { ret, buf_hash }));
            }
            _ => outcomes.push(Some(VecRun::Trap)),
        }
    }

    Ok((outcomes, covered_all, zir_block_vas))
}

type OracleOutcome = Result<(Vec<Option<VecRun>>, BTreeSet<u64>, Vec<u64>), String>;

struct GradeInput<'a> {
    va_str: String,
    name: String,
    count: usize,
    prepared: &'a PreparedCand,
    sig: &'a ParsedSignature,
    graph: &'a PointerGraph,
    native_runner: Option<&'a NativeOracleRunner>,
    total_blocks: usize,
    all_block_vas: &'a [u64],
    zir_res: OracleOutcome,
    native_res: Option<(&'a str, Vec<Option<VecRun>>)>,
    has_decompile_incomplete: bool,
    blind_spots: Vec<String>,
    timeout: Duration,
    started: Instant,
}

fn fmt_block_vas(vas: &[u64], covered: Option<&BTreeSet<u64>>) -> Vec<String> {
    vas.iter()
        .filter(|bva| covered.is_none_or(|c| !c.contains(bva)))
        .take(32)
        .map(|b| format!("0x{b:X}"))
        .collect()
}

fn summarize_certify_reason(res: &CertifyFunctionResult) -> String {
    match res.grade {
        CertifyGrade::Agrees => format!(
            "all {}/{} vectors agreed with independent oracle ({})",
            res.agreed_vectors,
            res.tested_vectors,
            res.oracles_used.join(", ")
        ),
        CertifyGrade::TentativeZirAgrees => format!(
            "all {}/{} vectors agreed with self-referential ZIR emulator only (pass --unsafe-host-exec for independent native oracle)",
            res.agreed_vectors, res.tested_vectors
        ),
        CertifyGrade::Differs => res
            .mismatch
            .as_ref()
            .map(|m| format!("mismatch[{}@{}]: {}", m.oracle, m.vector, m.reason))
            .unwrap_or_else(|| "compiled C differed from oracle output".into()),
        CertifyGrade::CompileFailed => res
            .compile_error
            .as_deref()
            .and_then(|e| e.lines().next())
            .filter(|s| !s.is_empty())
            .map(|s| format!("compile failed: {s}"))
            .unwrap_or_else(|| "compile failed".into()),
        CertifyGrade::Unchecked => {
            if !res.blind_spots.is_empty() {
                res.blind_spots.join("; ")
            } else {
                "unchecked: no verified oracle vectors".into()
            }
        }
    }
}

fn unchecked_early(
    va: String,
    name: String,
    total_blocks: usize,
    all_block_vas: &[u64],
    blind_spots: Vec<String>,
    started: Instant,
) -> CertifyFunctionResult {
    let mut res = CertifyFunctionResult {
        va,
        name,
        grade: CertifyGrade::Unchecked,
        reason: String::new(),
        agreed_vectors: 0,
        tested_vectors: 0,
        reached_blocks: 0,
        total_blocks,
        unreached_block_vas: fmt_block_vas(all_block_vas, None),
        oracles_used: Vec::new(),
        self_referential_oracle: true,
        blind_spots,
        mismatch: None,
        compile_error: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    res.reason = summarize_certify_reason(&res);
    res
}

fn is_cpp_void_destructor_name(name: &str) -> bool {
    let bare = name.split('@').next().unwrap_or(name);
    (bare.starts_with("_Z")
        && (bare.ends_with("D0Ev") || bare.ends_with("D1Ev") || bare.ends_with("D2Ev")))
        || bare.contains("::~")
}

fn is_aslr_tls_pointer_pair(a: u64, b: u64) -> bool {
    let is_user_ptr = |v: u64| {
        (0x1000_0000_0000..0x8000_0000_0000).contains(&v)
            && !matches!(
                v >> 48,
                0xCAFE | 0xBEEF | 0x1DA7 | 0x11BC | 0x11B0 | 0xB8E0 | 0x57AC
            )
    };
    a != b && is_user_ptr(a) && is_user_ptr(b)
}

fn grade_executions(input: GradeInput<'_>) -> CertifyFunctionResult {
    let GradeInput {
        va_str,
        name,
        count,
        prepared,
        sig,
        graph,
        native_runner,
        mut total_blocks,
        all_block_vas,
        zir_res,
        native_res,
        has_decompile_incomplete,
        mut blind_spots,
        timeout,
        started,
    } = input;
    let self_referential_oracle = native_res.is_none();
    if self_referential_oracle {
        blind_spots.push("self_referential_oracle:zir_emulator_shares_zeus_ir_lifter".into());
    }
    let has_writable_bound_globals =
        native_res.is_some() && prepared.native_global_binds.iter().any(|g| g.is_writable);
    let has_unresolved_ret_stub = blind_spots
        .iter()
        .any(|b| b == "unresolved_return_register");
    let trivially_empty_void = has_unresolved_ret_stub
        || (sig.ret_bits == 0
            && !sig.param_is_ptr.iter().any(|&p| p)
            && !has_writable_bound_globals
            && (native_res.is_some() || prepared.zir_stubs.is_empty()));
    let has_unmodeled_ext_state = blind_spots.iter().any(|b| {
        b == "global_fn_ptr_table_unmodeled"
            || b == "returns_relocated_global_address"
            || b == "aslr_pointer_return"
            || b == "unresolved_return_register"
    });
    let is_void_dtor = is_cpp_void_destructor_name(&name);
    let has_aslr_ret_hint = blind_spots.iter().any(|b| b == "aslr_pointer_return");
    if trivially_empty_void {
        blind_spots.push("trivially_empty_void:no_observable_return_or_pointer_output".into());
    }

    let (zir_vecs, covered_vas, zir_block_vas) = match zir_res {
        Ok((v, cov, blocks)) => (Some(v), cov, blocks),
        Err(reason) => {
            if native_res.is_none() {
                blind_spots.push(reason);
            }
            (None, BTreeSet::new(), Vec::new())
        }
    };
    let effective_blocks: &[u64] = if total_blocks == 0 && !zir_block_vas.is_empty() {
        total_blocks = zir_block_vas.len();
        &zir_block_vas
    } else {
        all_block_vas
    };
    let reached_blocks = if total_blocks == 0 {
        0
    } else {
        effective_blocks
            .iter()
            .filter(|bva| covered_vas.contains(bva))
            .count()
    };
    let mut res = CertifyFunctionResult {
        va: va_str,
        name,
        grade: CertifyGrade::Unchecked,
        reason: String::new(),
        agreed_vectors: 0,
        tested_vectors: 0,
        reached_blocks,
        total_blocks,
        unreached_block_vas: fmt_block_vas(effective_blocks, Some(&covered_vas)),
        oracles_used: Vec::new(),
        self_referential_oracle,
        blind_spots,
        mismatch: None,
        compile_error: None,
        elapsed_ms: 0,
    };

    let target_va =
        u64::from_str_radix(res.va.trim_start_matches("0x").trim_start_matches("0X"), 16).ok();
    let c_vecs = match compile_and_run_c(
        prepared,
        sig,
        graph,
        count,
        native_runner,
        timeout,
        target_va,
    ) {
        Ok(v) => v,
        Err(err) => {
            res.grade = CertifyGrade::CompileFailed;
            res.compile_error = Some(err);
            res.reason = summarize_certify_reason(&res);
            res.elapsed_ms = started.elapsed().as_millis() as u64;
            return res;
        }
    };

    // When native_res is available, cand.c calls real .so callees and is verified directly against native_res.
    let use_zir_for_grade = native_res.is_none() && zir_vecs.is_some();
    if use_zir_for_grade {
        res.oracles_used.push("zir_emulator".to_owned());
    }
    if let Some((lbl, _)) = &native_res {
        res.oracles_used.push((*lbl).to_owned());
    }
    if res.oracles_used.is_empty() {
        res.reason = summarize_certify_reason(&res);
        res.elapsed_ms = started.elapsed().as_millis() as u64;
        return res;
    }

    for k in 0..count {
        let oracle_ok = if use_zir_for_grade
            && let Some(ref zv) = zir_vecs
            && let Some(VecRun::Ok { ret, buf_hash }) = zv.get(k).copied().flatten()
        {
            Some(("zir_emulator", ret, buf_hash))
        } else if let Some((lbl, ref nv)) = native_res
            && let Some(VecRun::Ok { ret, buf_hash }) = nv.get(k).copied().flatten()
        {
            Some((lbl, ret, buf_hash))
        } else {
            None
        };
        let Some((olbl, o_ret, o_hash)) = oracle_ok else {
            continue;
        };
        res.tested_vectors += 1;
        match c_vecs.get(k).copied().flatten() {
            Some(VecRun::Ok {
                ret: c_ret,
                buf_hash: c_hash,
            }) => {
                let hash_mismatch = c_hash != o_hash;
                let ret_mismatch = if is_void_dtor { false } else { c_ret != o_ret };
                if ret_mismatch
                    && !hash_mismatch
                    && has_aslr_ret_hint
                    && is_aslr_tls_pointer_pair(c_ret, o_ret)
                {
                    res.reason = summarize_certify_reason(&res);
                    res.elapsed_ms = started.elapsed().as_millis() as u64;
                    return res;
                }
                if ret_mismatch || hash_mismatch {
                    if !has_decompile_incomplete && !has_unmodeled_ext_state {
                        res.grade = CertifyGrade::Differs;
                        res.mismatch = Some(CertifyMismatch {
                            vector: k,
                            oracle: olbl.to_owned(),
                            reason: format!(
                                "c=(ret=0x{c_ret:x}, hash=0x{c_hash:x}) vs {olbl}=(ret=0x{o_ret:x}, hash=0x{o_hash:x})"
                            ),
                        });
                    }
                    res.reason = summarize_certify_reason(&res);
                    res.elapsed_ms = started.elapsed().as_millis() as u64;
                    return res;
                }
                res.agreed_vectors += 1;
            }
            Some(VecRun::Trap) | None => {
                if !has_decompile_incomplete && !has_unmodeled_ext_state {
                    res.grade = CertifyGrade::Differs;
                    res.mismatch = Some(CertifyMismatch {
                        vector: k,
                        oracle: olbl.to_owned(),
                        reason: format!(
                            "compiled C trapped/aborted while {olbl} returned 0x{o_ret:x}"
                        ),
                    });
                }
                res.reason = summarize_certify_reason(&res);
                res.elapsed_ms = started.elapsed().as_millis() as u64;
                return res;
            }
        }
    }

    let oracle_trapped_vectors = count.saturating_sub(res.tested_vectors);
    if oracle_trapped_vectors > 0 {
        res.blind_spots.push(format!(
            "oracle_trapped_vectors:{oracle_trapped_vectors}/{count}"
        ));
    }

    res.grade = if res.agreed_vectors > 0
        && res.agreed_vectors == res.tested_vectors
        && oracle_trapped_vectors == 0
        && !trivially_empty_void
        && !has_decompile_incomplete
    {
        if self_referential_oracle {
            CertifyGrade::TentativeZirAgrees
        } else {
            CertifyGrade::Agrees
        }
    } else {
        if res.agreed_vectors == 0 {
            res.blind_spots
                .push("all_oracle_vectors_trapped_or_step_limited".into());
        }
        CertifyGrade::Unchecked
    };
    res.reason = summarize_certify_reason(&res);
    res.elapsed_ms = started.elapsed().as_millis() as u64;
    res
}

const WASM_ORACLE_FUEL_PER_VECTOR: u64 = 4_000_000;
const WASM_ORACLE_MAX_MEM_SNAPSHOT: usize = 4 * 1024 * 1024;
const WASM_ORACLE_MEM_HASH_CAP: usize = 4 * 1024 * 1024;

fn find_sparse_nonzero_spans(mem: &[u8], min_zero_gap: usize) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0usize;
    let len = mem.len();
    while i < len {
        let Some(rel_nz) = mem[i..].iter().position(|&b| b != 0) else {
            break;
        };
        let start = i + rel_nz;
        let mut end = start + 1;
        let mut cur = end;
        while cur < len {
            if mem[cur] != 0 {
                end = cur + 1;
                cur += 1;
            } else {
                let Some(next_nz_rel) = mem[cur..].iter().position(|&b| b != 0) else {
                    cur = len;
                    break;
                };
                if next_nz_rel >= min_zero_gap {
                    cur += next_nz_rel;
                    break;
                }
                end = cur + next_nz_rel + 1;
                cur = end;
            }
        }
        spans.push((start, end));
        i = cur;
    }
    spans
}

fn is_safe_wasm_bb_stmt(trimmed: &str, prev_trimmed: &str) -> bool {
    if trimmed.is_empty()
        || prev_trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('}')
        || trimmed.starts_with('{')
        || trimmed.starts_with("else")
        || trimmed.starts_with("case ")
        || trimmed.starts_with("default:")
        || trimmed.starts_with("static ")
        || trimmed.starts_with("extern ")
        || trimmed.starts_with("typedef ")
        || trimmed.starts_with("struct ")
        || trimmed.starts_with("union ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("__attribute__")
    {
        return false;
    }
    // Skip C variable declarations like `uint32_t v0;` or `int32_t x = 0;`
    for pfx in [
        "uint8_t ",
        "int8_t ",
        "uint16_t ",
        "int16_t ",
        "uint32_t ",
        "int32_t ",
        "uint64_t ",
        "int64_t ",
        "uintptr_t ",
        "intptr_t ",
        "size_t ",
        "float ",
        "double ",
        "char ",
        "unsigned ",
        "signed ",
        "int ",
        "long ",
        "short ",
        "const ",
        "volatile ",
        "void ",
        "bool ",
        "_Bool ",
    ] {
        if trimmed.starts_with(pfx) {
            return false;
        }
    }
    if trimmed.ends_with(':') && !trimmed.contains(' ') {
        return false;
    }
    if prev_trimmed.starts_with("switch ") || prev_trimmed.starts_with("switch(") {
        return false;
    }
    prev_trimmed.ends_with('{') || prev_trimmed.ends_with(';') || prev_trimmed.ends_with(':')
}

fn instrument_wasm_bb_lines(
    pseudocode: &zeus_decompiler::Pseudocode,
    fn_name: &str,
    all_block_vas: &[u64],
) -> String {
    if all_block_vas.is_empty() {
        return pseudocode.text(fn_name);
    }
    let sig = pseudocode
        .signature
        .clone()
        .unwrap_or_else(|| zeus_decompiler::Pseudocode::signature(fn_name));
    let mut out = String::with_capacity(sig.len() + pseudocode.lines.len() * 64 + 64);
    out.push_str(&sig);
    out.push('\n');
    out.push_str("    __hoz_wasm_bb[0] = 1;\n");
    let mut prev_trimmed = "{";
    for line in &pseudocode.lines {
        let indent = "    ".repeat(line.indent);
        let trimmed = line.text.trim();
        let mut injected = false;
        if line.address != 0 {
            let idx = all_block_vas
                .partition_point(|&b| b <= line.address)
                .saturating_sub(1);
            if idx < all_block_vas.len() && is_safe_wasm_bb_stmt(trimmed, prev_trimmed) {
                let _ = writeln!(out, "{indent}__hoz_wasm_bb[{idx}] = 1; {}", trimmed);
                injected = true;
            }
        }
        if !injected {
            let _ = writeln!(out, "{indent}{}", line.text);
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//") {
            prev_trimmed = trimmed;
        }
    }
    out.push_str("}\n");
    out
}

fn wasm_val_kind_from_core(
    vt: zeus_core::arch::WasmValType,
) -> Result<WasmOracleValKind, &'static str> {
    match vt {
        zeus_core::arch::WasmValType::I32 => Ok(WasmOracleValKind::I32),
        zeus_core::arch::WasmValType::I64 => Ok(WasmOracleValKind::I64),
        zeus_core::arch::WasmValType::F32 => Ok(WasmOracleValKind::F32),
        zeus_core::arch::WasmValType::F64 => Ok(WasmOracleValKind::F64),
        _ => Err("wasm_unsupported_valtype"),
    }
}

fn wasm_splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn canon_f32_bits_rs(bits: u32) -> u32 {
    if (bits & 0x7f80_0000) == 0x7f80_0000 && (bits & 0x007f_ffff) != 0 {
        0x7fc0_0000
    } else {
        bits
    }
}

fn canon_f64_bits_rs(bits: u64) -> u64 {
    if (bits & 0x7ff0_0000_0000_0000) == 0x7ff0_0000_0000_0000
        && (bits & 0x000f_ffff_ffff_ffff) != 0
    {
        0x7ff8_0000_0000_0000
    } else {
        bits
    }
}

fn generate_wasm_vectors(params: &[WasmOracleValKind], count: usize) -> Vec<Vec<u64>> {
    const I32_EDGE: &[i32] = &[
        0,
        1,
        -1,
        2,
        3,
        5,
        7,
        9,
        10,
        15,
        31,
        63,
        64,
        127,
        -128,
        0x7fff,
        -0x8000,
        i32::MAX,
        i32::MIN,
    ];
    const I64_EDGE: &[i64] = &[
        0,
        1,
        -1,
        2,
        7,
        15,
        64,
        -128,
        0x7fff,
        -0x8000,
        0x7fff_ffff,
        -0x8000_0000,
        i64::MAX,
        i64::MIN,
    ];
    const F64_EDGE: &[f64] = &[
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        2.0,
        -8.0,
        -80.0,
        -180.0,
        42.25,
        1000.5,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ];
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    let mut vecs = Vec::with_capacity(count);
    for k in 0..count {
        let mut row = Vec::with_capacity(params.len());
        for (slot, &kind) in params.iter().enumerate() {
            let bits = match kind {
                WasmOracleValKind::I32 => {
                    if k < I32_EDGE.len() {
                        let idx = (k + slot * 3) % I32_EDGE.len();
                        u64::from(I32_EDGE[idx] as u32)
                    } else {
                        u64::from(wasm_splitmix64(&mut state) as u32)
                    }
                }
                WasmOracleValKind::I64 => {
                    if k < I64_EDGE.len() {
                        let idx = (k + slot * 3) % I64_EDGE.len();
                        I64_EDGE[idx] as u64
                    } else {
                        wasm_splitmix64(&mut state)
                    }
                }
                WasmOracleValKind::F32 => {
                    let f = if k < F64_EDGE.len() {
                        F64_EDGE[(k + slot * 5) % F64_EDGE.len()] as f32
                    } else {
                        let r = (wasm_splitmix64(&mut state) & 0xffff) as i32 - 32768;
                        (r as f32) * 0.0625
                    };
                    u64::from(canon_f32_bits_rs(f.to_bits()))
                }
                WasmOracleValKind::F64 => {
                    let f = if k < F64_EDGE.len() {
                        F64_EDGE[(k + slot * 5) % F64_EDGE.len()]
                    } else {
                        let r = (wasm_splitmix64(&mut state) & 0xffff) as i32 - 32768;
                        (r as f64) * 0.0625
                    };
                    canon_f64_bits_rs(f.to_bits())
                }
            };
            row.push(bits);
        }
        vecs.push(row);
    }
    vecs
}

fn consume_c_atom_or_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'(' {
        let mut depth = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.')) {
        i += 1;
    }
    (i > 0).then_some(i)
}

fn rewrite_wasm_mem_derefs(src: &str) -> String {
    const MARKER: &str = " *)(uintptr_t)";
    let mut out = String::with_capacity(src.len() + 256);
    let mut rest = src;
    while let Some(pos) = rest.find(MARKER) {
        let prefix = &rest[..pos];
        let after = &rest[pos + MARKER.len()..];
        let Some(open_pos) = prefix.rfind("*(") else {
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        };
        let ty = prefix[open_pos + 2..].trim();
        let valid_ty = matches!(
            ty,
            "uint8_t"
                | "int8_t"
                | "char"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "uint64_t"
                | "int64_t"
                | "float"
                | "double"
        );
        if !valid_ty {
            // Leave `(void *)(uintptr_t)` / `(const void *)(uintptr_t)` for dedicated call rewrite.
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        }
        let Some(expr_len) = consume_c_atom_or_paren(after) else {
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        };
        let expr = &after[..expr_len];
        out.push_str(&prefix[..open_pos]);
        let _ = write!(
            out,
            "(*({ty} *)__hoz_wasm_ptr((uint32_t)({expr}), sizeof({ty})))"
        );
        rest = &after[expr_len..];
    }
    out.push_str(rest);
    // Second pass: rewrite bare `*(T *)local_var` dereferences (no `(uintptr_t)`) that hold
    // linear-memory offsets, leaving `#define` lines and mapped `g_*` macros untouched.
    const BARE_MARKER: &str = " *)";
    let mut final_out = String::with_capacity(out.len() + 128);
    for (li, line) in out.split('\n').enumerate() {
        if li > 0 {
            final_out.push('\n');
        }
        if line.trim_start().starts_with('#') || !line.contains(BARE_MARKER) {
            final_out.push_str(line);
            continue;
        }
        let mut lrest = line;
        while let Some(pos) = lrest.find(BARE_MARKER) {
            let prefix = &lrest[..pos];
            let after = &lrest[pos + BARE_MARKER.len()..];
            let Some(open_pos) = prefix.rfind("*(") else {
                final_out.push_str(&lrest[..pos + BARE_MARKER.len()]);
                lrest = after;
                continue;
            };
            let ty = prefix[open_pos + 2..].trim();
            let valid_ty = matches!(
                ty,
                "uint8_t"
                    | "int8_t"
                    | "char"
                    | "uint16_t"
                    | "int16_t"
                    | "uint32_t"
                    | "int32_t"
                    | "uint64_t"
                    | "int64_t"
                    | "float"
                    | "double"
            );
            let after_ws = after.trim_start();
            let skip = !valid_ty
                || after_ws.starts_with("__hoz_wasm_ptr(")
                || after_ws.starts_with("g_")
                || after_ws.starts_with('&')
                || after_ws.starts_with("(g_")
                || after_ws.starts_with("(&")
                || after_ws.starts_with("(__hoz_");
            if skip {
                final_out.push_str(&lrest[..pos + BARE_MARKER.len()]);
                lrest = after;
                continue;
            }
            let Some(expr_len) = consume_c_atom_or_paren(after_ws) else {
                final_out.push_str(&lrest[..pos + BARE_MARKER.len()]);
                lrest = after;
                continue;
            };
            let expr = &after_ws[..expr_len];
            if expr.contains("__hoz_wasm_ptr") {
                final_out.push_str(&lrest[..pos + BARE_MARKER.len()]);
                lrest = after;
                continue;
            }
            let ws_len = after.len() - after_ws.len();
            final_out.push_str(&prefix[..open_pos]);
            let _ = write!(
                final_out,
                "(*({ty} *)__hoz_wasm_ptr((uint32_t)({expr}), sizeof({ty})))"
            );
            lrest = &after[ws_len + expr_len..];
        }
        final_out.push_str(lrest);
    }
    final_out
}

fn rewrite_wasm_mem_intrinsic_calls(src: &str) -> String {
    let mut s = src.to_owned();
    for (orig, helper) in [
        ("memset(", "__hoz_wasm_memset("),
        ("memcpy(", "__hoz_wasm_memcpy("),
        ("memmove(", "__hoz_wasm_memmove("),
    ] {
        s = s.replace(orig, helper);
    }
    s = s.replace("(const void *)(uintptr_t)(", "(uint32_t)(");
    s = s.replace("(void *)(uintptr_t)(", "(uint32_t)(");
    s = s.replace("(const void *)(uintptr_t)", "(uint32_t)");
    s = s.replace("(void *)(uintptr_t)", "(uint32_t)");
    s
}

fn try_rewrite_wasm_global_mem_decl(
    trimmed: &str,
    mem_len: usize,
) -> Option<(Vec<String>, Vec<String>)> {
    let trimmed = trimmed.split("/*").next().unwrap_or(trimmed).trim();
    if !trimmed.starts_with("static ") || !trimmed.ends_with(';') || trimmed.contains('=') {
        return None;
    }
    let body = trimmed.strip_prefix("static ")?.strip_suffix(';')?.trim();
    // Skip `static uint64_t wasm_globals[...]` (handled separately) and `static const ...`.
    if body.starts_with("const ") || body.contains("wasm_globals[") {
        return None;
    }
    let (ty, rest) = if let Some(r) = body.strip_prefix("struct ") {
        let mut it = r.splitn(2, char::is_whitespace);
        let sname = it.next()?.trim();
        let rem = it.next()?.trim();
        (format!("struct {sname}"), rem)
    } else if let Some(r) = body.strip_prefix("union ") {
        let mut it = r.splitn(2, char::is_whitespace);
        let sname = it.next()?.trim();
        let rem = it.next()?.trim();
        (format!("union {sname}"), rem)
    } else {
        let mut it = body.splitn(2, char::is_whitespace);
        let tname = it.next()?.trim();
        let rem = it.next()?.trim();
        if !matches!(
            tname,
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "uint64_t"
                | "int64_t"
                | "float"
                | "double"
        ) {
            return None;
        }
        (tname.to_owned(), rem)
    };
    let mut macros = Vec::new();
    let mut names = Vec::new();
    for item in rest.split(',') {
        let it = item.trim();
        let (ident, is_array) = if let Some((id, br)) = it.split_once('[') {
            let _len_s = br.strip_suffix(']')?.trim();
            (id.trim(), true)
        } else {
            (it, false)
        };
        let hex = ident.strip_prefix("g_")?;
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let addr = usize::from_str_radix(hex, 16).ok()?;
        if addr >= mem_len {
            return None;
        }
        if is_array {
            macros.push(format!(
                "#define {ident} (({ty} *)__hoz_wasm_ptr({addr}u, sizeof({ty})))"
            ));
        } else {
            macros.push(format!(
                "#define {ident} (*(({ty} *)__hoz_wasm_ptr({addr}u, sizeof({ty}))))"
            ));
        }
        names.push(format!("{ident}:{addr}:{is_array}"));
    }
    (!macros.is_empty()).then_some((macros, names))
}

fn rewrite_wasm_global_offset_casts(
    src: &str,
    mapped_arrays: &[(String, usize)],
    mapped_scalars: &[(String, usize)],
) -> String {
    if mapped_arrays.is_empty() && mapped_scalars.is_empty() {
        return src.to_owned();
    }
    let mut s = src.to_owned();
    // First rewrite `(uintptr_t)(&g_XXXX)` and `(uintptr_t)&g_XXXX` for BOTH arrays and scalars.
    for (ident, addr) in mapped_arrays.iter().chain(mapped_scalars.iter()) {
        for (pfx, sfx) in [("(uintptr_t)(&", ")"), ("(uintptr_t)&", "")] {
            let needle = format!("{pfx}{ident}{sfx}");
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(pos) = rest.find(&needle) {
                let after_idx = pos + needle.len();
                let next_ch = rest[after_idx..].chars().next();
                let is_ident_boundary = !sfx.is_empty()
                    || next_ch.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
                if is_ident_boundary {
                    out.push_str(&rest[..pos]);
                    let _ = write!(out, "(uintptr_t)((uint32_t){addr}u)");
                    rest = &rest[after_idx..];
                } else {
                    out.push_str(&rest[..after_idx]);
                    rest = &rest[after_idx..];
                }
            }
            out.push_str(rest);
            s = out;
        }
    }
    for (ident, addr) in mapped_arrays {
        for pfx in ["(uintptr_t)(", "(uintptr_t)"] {
            let needle = format!("{pfx}{ident}");
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(pos) = rest.find(&needle) {
                let after_idx = pos + needle.len();
                let next_ch = rest[after_idx..].chars().next();
                let is_ident_boundary =
                    next_ch.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
                if is_ident_boundary {
                    out.push_str(&rest[..pos]);
                    let _ = write!(out, "{pfx}((uint32_t){addr}u)");
                    rest = &rest[after_idx..];
                } else {
                    out.push_str(&rest[..after_idx]);
                    rest = &rest[after_idx..];
                }
            }
            out.push_str(rest);
            s = out;
        }
        // Rewrite `&g_XXXX` -> `g_XXXX` for mapped array globals (macro already yields a pointer).
        let amp_needle = format!("&{ident}");
        let mut amp_out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(pos) = rest.find(&amp_needle) {
            let after_idx = pos + amp_needle.len();
            let next_ch = rest[after_idx..].chars().next();
            let prev_ch = rest[..pos].chars().next_back();
            let is_boundary = next_ch.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
                && prev_ch != Some('&');
            if is_boundary {
                amp_out.push_str(&rest[..pos]);
                amp_out.push_str(ident);
                rest = &rest[after_idx..];
            } else {
                amp_out.push_str(&rest[..after_idx]);
                rest = &rest[after_idx..];
            }
        }
        amp_out.push_str(rest);
        s = amp_out;
    }
    // Rewrite bare `g_XXXX` call arguments on non-#define lines to their numeric linear offset.
    if mapped_arrays.is_empty() {
        return s;
    }
    let mut lines_out = String::with_capacity(s.len());
    for (li, line) in s.split('\n').enumerate() {
        if li > 0 {
            lines_out.push('\n');
        }
        if line.trim_start().starts_with("#define ") {
            lines_out.push_str(line);
            continue;
        }
        let mut cur = line.to_owned();
        for (ident, addr) in mapped_arrays {
            if !cur.contains(ident.as_str()) {
                continue;
            }
            let mut replaced = String::with_capacity(cur.len());
            let mut rest = cur.as_str();
            while let Some(pos) = rest.find(ident.as_str()) {
                let after_idx = pos + ident.len();
                let before_trimmed = rest[..pos].trim_end();
                let prev_non_ws = before_trimmed.chars().next_back();
                let next_non_ws = rest[after_idx..].trim_start().chars().next();
                let prev_ok = rest[..pos]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
                let next_ok = rest[after_idx..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
                // Only treat `(` as a function call when preceded by an identifier char,
                // never a cast dereference like `*(uint32_t *)(g_10AF8C)`.
                let is_open_call = prev_non_ws == Some('(')
                    && before_trimmed
                        .strip_suffix('(')
                        .and_then(|s| s.trim_end().chars().next_back())
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                let is_call_arg = prev_ok
                    && next_ok
                    && (prev_non_ws == Some(',') || is_open_call)
                    && matches!(next_non_ws, Some(',' | ')'));
                if is_call_arg {
                    replaced.push_str(&rest[..pos]);
                    let _ = write!(replaced, "0x{addr:X}u");
                    rest = &rest[after_idx..];
                } else {
                    replaced.push_str(&rest[..after_idx]);
                    rest = &rest[after_idx..];
                }
            }
            replaced.push_str(rest);
            cur = replaced;
        }
        lines_out.push_str(&cur);
    }
    lines_out
}

fn unescape_c_string_literal(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'0' => out.push(0),
                b'x' if i + 2 < bytes.len() => {
                    let h = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                    let v = u8::from_str_radix(h, 16).ok()?;
                    out.push(v);
                    i += 2;
                }
                other => out.push(other),
            }
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    Some(out)
}

fn rewrite_wasm_string_literals_to_offsets(src: &str, init_mem: &[u8]) -> String {
    if init_mem.is_empty() || !src.contains('"') {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len());
    for (li, line) in src.split('\n').enumerate() {
        if li > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            out.push_str(line);
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut last = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    let end = i + 1;
                    let prev_non_ws = line[..start].trim_end().chars().next_back();
                    let next_non_ws = line[end..].trim_start().chars().next();
                    let is_call_arg = matches!(prev_non_ws, Some('(' | ','))
                        && matches!(next_non_ws, Some(',' | ')'));
                    if is_call_arg
                        && let Some(needle) = unescape_c_string_literal(&line[start + 1..i])
                        && !needle.is_empty()
                        && let Some(off) = init_mem
                            .windows(needle.len())
                            .position(|w| w == needle.as_slice())
                    {
                        out.push_str(&line[last..start]);
                        let _ = write!(out, "0x{off:X}u");
                        last = end;
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
        out.push_str(&line[last..]);
    }
    out
}

const MAX_WASM_LINKED_CALLEES: usize = 48;
const WASM_HARNESS_MAX_MEM: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum WasmVecRun {
    Ok {
        ret: u64,
        ret_hi: Option<u64>,
        buf_hash: u64,
    },
    Trap,
    Unlinked,
}

fn wasm_val_c_type(k: WasmOracleValKind) -> &'static str {
    match k {
        WasmOracleValKind::I32 => "uint32_t",
        WasmOracleValKind::I64 => "uint64_t",
        WasmOracleValKind::F32 => "float",
        WasmOracleValKind::F64 => "double",
    }
}

fn wasm_val_tag(k: WasmOracleValKind) -> &'static str {
    match k {
        WasmOracleValKind::I32 => "u32",
        WasmOracleValKind::I64 => "u64",
        WasmOracleValKind::F32 => "f32",
        WasmOracleValKind::F64 => "f64",
    }
}

fn wasm_ret2_typedef_and_name(results: &[WasmOracleValKind]) -> Option<(String, String)> {
    if results.len() != 2 {
        return None;
    }
    let name = format!(
        "wasm_ret_{}_{}_t",
        wasm_val_tag(results[0]),
        wasm_val_tag(results[1])
    );
    let guard = name.to_ascii_uppercase();
    let def = format!(
        "#ifndef {guard}_DEFINED\n#define {guard}_DEFINED\ntypedef struct {{ {} r0; {} r1; }} {name};\n#endif",
        wasm_val_c_type(results[0]),
        wasm_val_c_type(results[1])
    );
    Some((name, def))
}

fn parse_wasm_runner_stdout(stdout: &str, count: usize) -> Vec<Option<WasmVecRun>> {
    let mut out = vec![None; count];
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        let Some(idx_s) = parts.next() else {
            continue;
        };
        let Ok(idx) = idx_s.parse::<usize>() else {
            continue;
        };
        if idx >= count {
            continue;
        }
        match tag {
            "TRAP" => out[idx] = Some(WasmVecRun::Trap),
            "UNLINKED" => out[idx] = Some(WasmVecRun::Unlinked),
            "OK" => {
                if let (Some(r_s), Some(h_s)) = (parts.next(), parts.next())
                    && let (Ok(ret), Ok(buf_hash)) =
                        (u64::from_str_radix(r_s, 16), u64::from_str_radix(h_s, 16))
                {
                    out[idx] = Some(WasmVecRun::Ok {
                        ret,
                        ret_hi: None,
                        buf_hash,
                    });
                }
            }
            "OK2" => {
                if let (Some(r0_s), Some(r1_s), Some(h_s)) =
                    (parts.next(), parts.next(), parts.next())
                    && let (Ok(ret), Ok(r1), Ok(buf_hash)) = (
                        u64::from_str_radix(r0_s, 16),
                        u64::from_str_radix(r1_s, 16),
                        u64::from_str_radix(h_s, 16),
                    )
                {
                    out[idx] = Some(WasmVecRun::Ok {
                        ret,
                        ret_hi: Some(r1),
                        buf_hash,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn is_wasm_host_import_ident(wasm_info: &zeus_core::arch::WasmModuleInfo, ident: &str) -> bool {
    let ci = zeus_decompiler::identifier(ident);
    wasm_info.imports.iter().any(|imp| {
        imp.kind == zeus_core::arch::WasmImportKind::Function
            && !imp.name.is_empty()
            && (imp.name == ident
                || zeus_decompiler::identifier(&imp.name) == ci
                || ci.ends_with(&zeus_decompiler::identifier(&imp.name)))
    })
}

fn is_wasm_helper_name(name: &str) -> bool {
    matches!(
        name,
        "wasm_div_s32"
            | "wasm_rem_s32"
            | "wasm_div_u32"
            | "wasm_rem_u32"
            | "wasm_div_s64"
            | "wasm_rem_s64"
            | "wasm_div_u64"
            | "wasm_rem_u64"
            | "wasm_global_get"
            | "wasm_global_set"
            | "wasm_memory_grow"
            | "wasm_memory_size"
    )
}

#[derive(Default)]
struct WasmExtractedUnit {
    unlinked_callees: Vec<String>,
    type_defs: Vec<(String, String)>,
    inline_helpers: Vec<(String, String)>,
    global_macros: Vec<(String, String)>,
    global_arrays: Vec<(String, usize)>,
    global_scalars: Vec<(String, usize)>,
    proto: Option<String>,
    fn_body: String,
    uses_mem: bool,
    uses_globals: bool,
    has_unmapped_global_array: bool,
}

fn extract_wasm_unit(c_body: &str, init_mem: Option<&[u8]>) -> WasmExtractedUnit {
    let mem_len = init_mem.map_or(0, |m| m.len());
    let mut u = WasmExtractedUnit::default();
    let lines: Vec<&str> = c_body.lines().collect();
    let mut i = 0usize;
    let mut in_preamble = true;
    let mut body_lines: Vec<String> = Vec::new();
    let mut seen_macros: BTreeSet<String> = BTreeSet::new();
    let mut has_globals_decl = false;
    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = raw_line.trim();
        i += 1;
        if trimmed.is_empty() {
            if !in_preamble {
                body_lines.push(String::new());
            }
            continue;
        }
        if in_preamble {
            if trimmed.starts_with("#include ") {
                continue;
            }
            if trimmed.starts_with("#ifndef WASM_RET_") {
                while i < lines.len() && lines[i].trim() != "#endif" {
                    i += 1;
                }
                if i < lines.len() {
                    i += 1;
                }
                continue;
            }
            if trimmed.starts_with("static inline ") {
                let mut block = String::from(raw_line);
                let mut depth =
                    raw_line.matches('{').count() as isize - raw_line.matches('}').count() as isize;
                while depth > 0 && i < lines.len() {
                    let nl = lines[i];
                    i += 1;
                    block.push('\n');
                    block.push_str(nl);
                    depth += nl.matches('{').count() as isize - nl.matches('}').count() as isize;
                }
                let key = trimmed
                    .split('(')
                    .next()
                    .unwrap_or(trimmed)
                    .trim()
                    .to_owned();
                u.inline_helpers.push((key, block));
                continue;
            }
            if (trimmed.starts_with("struct ")
                || trimmed.starts_with("union ")
                || trimmed.starts_with("typedef struct ")
                || trimmed.starts_with("typedef union "))
                && !trimmed.contains('(')
                || (trimmed.starts_with("struct auto_s_")
                    || trimmed.starts_with("union auto_s_")
                    || trimmed.starts_with("typedef struct ")
                    || trimmed.starts_with("typedef union "))
                    && trimmed.find('{').unwrap_or(usize::MAX)
                        < trimmed.find('(').unwrap_or(usize::MAX)
            {
                let mut block = String::from(raw_line);
                let mut depth =
                    raw_line.matches('{').count() as isize - raw_line.matches('}').count() as isize;
                while (depth > 0 || !block.trim_end().ends_with(';')) && i < lines.len() {
                    let nl = lines[i];
                    i += 1;
                    block.push('\n');
                    block.push_str(nl);
                    depth += nl.matches('{').count() as isize - nl.matches('}').count() as isize;
                    if depth <= 0 && nl.trim_end().ends_with(';') {
                        break;
                    }
                }
                let key = if let Some(rest) = trimmed.strip_prefix("typedef ") {
                    rest.split('{').next().unwrap_or(trimmed).trim().to_owned()
                } else {
                    trimmed
                        .split('{')
                        .next()
                        .unwrap_or(trimmed)
                        .trim_end_matches(';')
                        .trim()
                        .to_owned()
                };
                u.type_defs.push((key, block));
                continue;
            }
            if trimmed.starts_with("typedef ") && trimmed.ends_with(';') && !trimmed.contains('{') {
                u.type_defs.push((trimmed.to_owned(), raw_line.to_owned()));
                continue;
            }
            // Start of function signature!
            let mut sig_parts = vec![raw_line.to_owned()];
            let mut cur = raw_line;
            while !cur.contains('{') && i < lines.len() {
                cur = lines[i];
                i += 1;
                sig_parts.push(cur.to_owned());
            }
            let joined = sig_parts.join("\n");
            if let Some((hdr, tail)) = joined.split_once('{') {
                let norm_hdr = hdr.split_whitespace().collect::<Vec<_>>().join(" ");
                u.proto = Some(format!("{norm_hdr};"));
                body_lines.push(format!("{norm_hdr} {{{tail}"));
            } else {
                body_lines.push(joined);
            }
            in_preamble = false;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("__attribute__((weak)) extern ") {
            let mut full = String::from(rest);
            while !full.trim_end().ends_with(';') && i < lines.len() {
                let nl = lines[i];
                i += 1;
                full.push(' ');
                full.push_str(nl.trim());
            }
            let no_semi = full.trim().trim_end_matches(';').trim();
            let items = no_semi.split_once(' ').map_or(no_semi, |(_, r)| r);
            for it in items.split(',') {
                let sym = it
                    .trim()
                    .trim_start_matches('*')
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !sym.is_empty()
                    && !sym.starts_with("__builtin_")
                    && !sym.starts_with("double_")
                    && !sym.starts_with("float_")
                    && !is_wasm_helper_name(sym)
                    && !sym.starts_with("wasm_i32_")
                    && !sym.starts_with("wasm_i64_")
                    && !sym.starts_with("wasm_f32_")
                    && !sym.starts_with("wasm_f64_")
                {
                    u.unlinked_callees.push(sym.to_owned());
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("#define ") {
            let mut mline = String::from(raw_line);
            if trimmed.ends_with('\\') {
                while i < lines.len() {
                    let nl = lines[i];
                    i += 1;
                    mline.push('\n');
                    mline.push_str(nl);
                    if !nl.trim_end().ends_with('\\') {
                        break;
                    }
                }
            }
            let joined = mline.replace("\\\n", " ").replace('\n', " ");
            let joined_rest = joined.trim().strip_prefix("#define ").unwrap_or(rest);
            let collapsed = joined_rest.split_whitespace().collect::<Vec<_>>().join(" ");
            let macro_name = collapsed
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if matches!(
                macro_name,
                "wasm_global_get" | "wasm_global_set" | "wasm_memory_grow" | "wasm_memory_size"
            ) {
                continue;
            }
            if collapsed.contains(") ? (") && collapsed.contains(")(__VA_ARGS__)") {
                continue;
            }
            if !macro_name.is_empty() && seen_macros.insert(macro_name.to_owned()) {
                body_lines.push(mline);
            }
            continue;
        }
        if trimmed.starts_with("static uint64_t wasm_globals[") {
            has_globals_decl = true;
            u.uses_globals = true;
            continue;
        }
        if trimmed.starts_with("extern void *memset(")
            || trimmed.starts_with("extern void *memcpy(")
            || trimmed.starts_with("extern void *memmove(")
        {
            continue;
        }
        if trimmed.starts_with("static uint8_t g_")
            || trimmed.starts_with("static int8_t g_")
            || trimmed.starts_with("static uint16_t g_")
            || trimmed.starts_with("static int16_t g_")
            || trimmed.starts_with("static uint32_t g_")
            || trimmed.starts_with("static int32_t g_")
            || trimmed.starts_with("static uint64_t g_")
            || trimmed.starts_with("static int64_t g_")
            || trimmed.starts_with("static struct ")
            || trimmed.starts_with("static union ")
        {
            if mem_len > 0
                && let Some((macros, names)) = try_rewrite_wasm_global_mem_decl(trimmed, mem_len)
            {
                u.uses_mem = true;
                for (macro_line, entry) in macros.into_iter().zip(names.iter()) {
                    let ident = entry.split(':').next().unwrap_or("").to_owned();
                    if !ident.is_empty() {
                        u.global_macros.push((ident, macro_line));
                    }
                }
                for entry in names {
                    let mut parts = entry.split(':');
                    if let (Some(id), Some(addr_s), Some(is_arr)) =
                        (parts.next(), parts.next(), parts.next())
                        && let Ok(addr) = addr_s.parse::<usize>()
                    {
                        if is_arr == "true" {
                            u.global_arrays.push((id.to_owned(), addr));
                        } else {
                            u.global_scalars.push((id.to_owned(), addr));
                        }
                    }
                }
                continue;
            } else {
                u.has_unmapped_global_array = true;
            }
        }
        body_lines.push(raw_line.to_owned());
    }
    let body_raw = rewrite_wasm_global_offset_casts(
        &body_lines.join("\n"),
        &u.global_arrays,
        &u.global_scalars,
    );
    let body_str = match init_mem {
        Some(mem) => rewrite_wasm_string_literals_to_offsets(&body_raw, mem),
        None => body_raw,
    };
    let body_mem = rewrite_wasm_mem_derefs(&body_str);
    u.uses_mem |= body_mem.contains("__hoz_wasm_ptr(")
        || body_str.contains("memset(")
        || body_str.contains("memcpy(")
        || body_str.contains("memmove(")
        || body_str.contains("wasm_memory_grow(")
        || body_str.contains("wasm_memory_size(");
    u.uses_globals |= has_globals_decl
        || body_str.contains("wasm_global_get(")
        || body_str.contains("wasm_global_set(");
    let mut final_body = rewrite_wasm_mem_intrinsic_calls(&body_mem);
    // Replace any local `static` macro scope collisions when linked by keeping `#undef` hygiene.
    let _ = final_body.len();
    if final_body.contains("wasm_memory_grow(") {
        final_body = final_body.replace("wasm_memory_grow(", "__hoz_wasm_memory_grow(");
    }
    if final_body.contains("wasm_memory_size(") {
        final_body = final_body.replace("wasm_memory_size(", "__hoz_wasm_memory_size(");
    }
    u.fn_body = final_body;
    u
}

#[allow(clippy::too_many_arguments)]
fn prepare_wasm_cand_c(
    analysis: Option<&Analysis>,
    types: Option<&TypeLibrary>,
    wasm_info: &zeus_core::arch::WasmModuleInfo,
    c_body: &str,
    sig: &ParsedSignature,
    results: &[WasmOracleValKind],
    init_mem: Option<&[u8]>,
    bb_count: usize,
    timeout: Duration,
) -> (String, Vec<String>, bool, bool, bool) {
    let mem_len = init_mem.map_or(0, |m| m.len());
    let root_unit = extract_wasm_unit(c_body, init_mem);
    let mut all_type_defs: BTreeMap<String, String> = BTreeMap::new();
    let mut all_inline_helpers: BTreeMap<String, String> = BTreeMap::new();
    let mut linked_protos: Vec<String> = Vec::new();
    let mut linked_units: Vec<(Vec<(String, String)>, String)> = Vec::new();
    let mut linked_names: BTreeSet<String> = BTreeSet::new();
    let mut stubbed_unlinked: BTreeSet<String> = BTreeSet::new();
    let mut panic_trap_stubs: BTreeSet<String> = BTreeSet::new();
    let mut unlinked_has_import = false;
    let mut uses_mem = root_unit.uses_mem;
    let mut uses_globals = root_unit.uses_globals;
    let mut has_unmapped_global_array = root_unit.has_unmapped_global_array;

    linked_names.insert(sig.fn_sym.clone());
    for (k, v) in root_unit.type_defs {
        all_type_defs.entry(k).or_insert(v);
    }
    for (k, v) in root_unit.inline_helpers {
        all_inline_helpers.entry(k).or_insert(v);
    }

    // Build identifier -> VA map for defined Wasm functions to support recursive pure callee linking.
    let mut defined_map: BTreeMap<String, u64> = BTreeMap::new();
    if analysis.is_some() {
        for wf in &wasm_info.functions {
            let id = zeus_decompiler::identifier(&wf.name);
            if !id.is_empty() {
                defined_map.entry(id).or_insert(wf.va);
            }
        }
    }

    let mut queue: VecDeque<String> = VecDeque::new();
    for c in &root_unit.unlinked_callees {
        if !linked_names.contains(c) {
            queue.push_back(c.clone());
        }
    }
    let decomp_deadline = u64::try_from(timeout.as_millis())
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(2_000);
    let mut unlinked_direct_missing = Vec::new();

    while let Some(callee_sym) = queue.pop_front() {
        if linked_names.contains(&callee_sym)
            || stubbed_unlinked.contains(&callee_sym)
            || panic_trap_stubs.contains(&callee_sym)
        {
            continue;
        }
        if is_wasm_host_import_ident(wasm_info, &callee_sym) {
            unlinked_has_import = true;
            stubbed_unlinked.insert(callee_sym);
            continue;
        }
        if callee_sym.contains("panicking_panic") || callee_sym.contains("rust_begin_unwind") {
            panic_trap_stubs.insert(callee_sym);
            continue;
        }
        let Some(analysis_ref) = analysis else {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        };
        let Some(&cva) = defined_map.get(&callee_sym) else {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        };
        if linked_units.len() >= MAX_WASM_LINKED_CALLEES {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        }
        let Ok(cdec) = decompile_ssa_with_options(
            analysis_ref,
            cva,
            types,
            None,
            None,
            None,
            DecompileOptions {
                inline_rodata_arrays: true,
                emit_stage_lines: false,
                deadline_ms: Some(decomp_deadline),
                ..DecompileOptions::default()
            },
        ) else {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        };
        let cname = analysis_ref
            .display_name(cva)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("sub_{cva:X}"));
        let ctext = cdec.pseudocode.text(&cname);
        if cdec.status == DecompileStatus::BudgetExceeded
            || cdec.provenance.summary.opaque > 0
            || cdec.provenance.summary.unaccounted > 0
            || ctext.contains("wasm_table_set(")
            || ctext.contains("wasm_table_get(")
            || ctext.contains("wasm_table_grow(")
            || ctext.contains("wasm_table_size(")
            || ctext.contains("opaque(")
            || ctext.contains("unlifted(")
        {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        }
        let cunit = extract_wasm_unit(&ctext, init_mem);
        if cunit.has_unmapped_global_array || cunit.proto.is_none() {
            unlinked_direct_missing.push(callee_sym.clone());
            stubbed_unlinked.insert(callee_sym);
            continue;
        }
        let actual_sym = parse_c_signature(&ctext)
            .map(|cs| cs.fn_sym)
            .unwrap_or_else(|| callee_sym.clone());
        linked_names.insert(callee_sym);
        linked_names.insert(actual_sym);
        uses_mem |= cunit.uses_mem;
        uses_globals |= cunit.uses_globals;
        has_unmapped_global_array |= cunit.has_unmapped_global_array;
        for (k, v) in cunit.type_defs {
            all_type_defs.entry(k).or_insert(v);
        }
        for (k, v) in cunit.inline_helpers {
            all_inline_helpers.entry(k).or_insert(v);
        }
        for sub in cunit.unlinked_callees {
            if !linked_names.contains(&sub) && !stubbed_unlinked.contains(&sub) {
                queue.push_back(sub);
            }
        }
        if let Some(proto) = cunit.proto {
            linked_protos.push(proto);
        }
        linked_units.push((cunit.global_macros, cunit.fn_body));
    }

    // Determine memory capacity matching wasmi's memory limit.
    let declared_max = wasm_info
        .memories
        .first()
        .and_then(|m| m.max_pages)
        .map(|mp| {
            (mp as usize)
                .saturating_mul(65_536)
                .min(WASM_HARNESS_MAX_MEM)
        });
    let mem_cap = declared_max
        .unwrap_or(WASM_HARNESS_MAX_MEM)
        .max(mem_len.max(1));

    let mut out = String::with_capacity(root_unit.fn_body.len() + 4096);
    out.push_str("#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n");
    let bb_cap = bb_count.max(1);
    let _ = writeln!(out, "uint8_t __hoz_wasm_bb[{bb_cap}];");
    out.push_str("extern uintptr_t __hoz_wasm_unlinked_hit(void);\n");
    let mut mem_spans: Vec<(usize, usize)> = Vec::new();
    if let Some(mem) = init_mem {
        let init_len = mem.len();
        let _ = writeln!(out, "const size_t __hoz_wasm_mem_init_size = {init_len}u;");
        let _ = writeln!(out, "const size_t __hoz_wasm_mem_cap = {mem_cap}u;");
        let _ = writeln!(out, "size_t __hoz_wasm_mem_size = {init_len}u;");
        let _ = writeln!(out, "static size_t __hoz_wasm_mem_hwm = {init_len}u;");
        let _ = writeln!(out, "uint8_t __hoz_wasm_mem[{mem_cap}];");
        mem_spans = find_sparse_nonzero_spans(mem, 64);
        for (si, &(start, end)) in mem_spans.iter().enumerate() {
            let slen = end - start;
            let _ = write!(
                out,
                "static const uint8_t __hoz_wasm_span_{si}[{slen}] = {{"
            );
            for (i, &b) in mem[start..end].iter().enumerate() {
                if i % 16 == 0 {
                    out.push('\n');
                }
                let _ = write!(out, "0x{b:02X},");
            }
            out.push_str("\n};\n");
        }
    } else {
        out.push_str("const size_t __hoz_wasm_mem_init_size = 0u;\nconst size_t __hoz_wasm_mem_cap = 0u;\nsize_t __hoz_wasm_mem_size = 0u;\nstatic size_t __hoz_wasm_mem_hwm = 0u;\nuint8_t __hoz_wasm_mem[1];\n");
    }
    out.push_str(
        "static inline uint8_t *__hoz_wasm_ptr(uint32_t off, size_t sz) { if ((uint64_t)off + (uint64_t)sz > (uint64_t)__hoz_wasm_mem_size) __builtin_trap(); return __hoz_wasm_mem + off; }\n\
static inline void *__hoz_wasm_memset(uint32_t dst, int c, size_t n) { if ((uint64_t)dst + (uint64_t)n > (uint64_t)__hoz_wasm_mem_size) __builtin_trap(); return memset(__hoz_wasm_mem + dst, c, n); }\n\
static inline void *__hoz_wasm_memcpy(uint32_t dst, uint32_t src, size_t n) { if ((uint64_t)dst + (uint64_t)n > (uint64_t)__hoz_wasm_mem_size || (uint64_t)src + (uint64_t)n > (uint64_t)__hoz_wasm_mem_size) __builtin_trap(); return memcpy(__hoz_wasm_mem + dst, __hoz_wasm_mem + src, n); }\n\
static inline void *__hoz_wasm_memmove(uint32_t dst, uint32_t src, size_t n) { if ((uint64_t)dst + (uint64_t)n > (uint64_t)__hoz_wasm_mem_size || (uint64_t)src + (uint64_t)n > (uint64_t)__hoz_wasm_mem_size) __builtin_trap(); return memmove(__hoz_wasm_mem + dst, __hoz_wasm_mem + src, n); }\n\
static inline uint32_t __hoz_wasm_memory_size(void) { return (uint32_t)(__hoz_wasm_mem_size >> 16); }\n\
static inline uint32_t __hoz_wasm_memory_grow(uint32_t delta) { uint32_t old = (uint32_t)(__hoz_wasm_mem_size >> 16); uint64_t add = (uint64_t)delta << 16; if (add > (uint64_t)__hoz_wasm_mem_cap - (uint64_t)__hoz_wasm_mem_size) return (uint32_t)-1; memset(__hoz_wasm_mem + __hoz_wasm_mem_size, 0, (size_t)add); __hoz_wasm_mem_size += (size_t)add; if (__hoz_wasm_mem_size > __hoz_wasm_mem_hwm) __hoz_wasm_mem_hwm = __hoz_wasm_mem_size; return old; }\n",
    );

    // Emit shared wasm_globals table initialized directly from wasm_info.globals!
    let gcap = wasm_info.globals.len().next_power_of_two().max(64);
    let gmask = gcap - 1;
    let ginits: Vec<String> = wasm_info
        .globals
        .iter()
        .enumerate()
        .filter(|(_, g)| g.init_value != 0)
        .map(|(i, g)| format!("[{i}] = 0x{:X}ULL", g.init_value))
        .collect();
    if ginits.is_empty() {
        let _ = writeln!(
            out,
            "static const uint64_t __hoz_wasm_globals_init[{gcap}];"
        );
    } else {
        let _ = writeln!(
            out,
            "static const uint64_t __hoz_wasm_globals_init[{gcap}] = {{ {} }};",
            ginits.join(", ")
        );
    }
    let _ = writeln!(out, "static uint64_t wasm_globals[{gcap}];");
    let _ = writeln!(
        out,
        "#define wasm_global_get(idx) (wasm_globals[(uint32_t)(idx) & {gmask}u])\n\
#define wasm_global_set(idx, val) ((void)(wasm_globals[(uint32_t)(idx) & {gmask}u] = (uint64_t)(val)))"
    );
    out.push_str("void __hoz_wasm_reset_state(void) { memcpy(wasm_globals, __hoz_wasm_globals_init, sizeof(wasm_globals)); ");
    if init_mem.is_some() {
        out.push_str("if (__hoz_wasm_mem_hwm > 0) memset(__hoz_wasm_mem, 0, __hoz_wasm_mem_hwm); __hoz_wasm_mem_size = __hoz_wasm_mem_init_size; __hoz_wasm_mem_hwm = __hoz_wasm_mem_init_size; ");
        for (si, &(start, end)) in mem_spans.iter().enumerate() {
            let slen = end - start;
            let _ = write!(
                out,
                "memcpy(__hoz_wasm_mem + {start}u, __hoz_wasm_span_{si}, {slen}u); "
            );
        }
    }
    out.push_str("}\n");

    if let Some((_, def)) = wasm_ret2_typedef_and_name(results) {
        out.push_str(&def);
        out.push('\n');
    }
    // Emit forward declarations for all auto_s_* structs before full defs in case of mutual refs.
    for key in all_type_defs.keys() {
        if key.starts_with("struct auto_s_") || key.starts_with("union auto_s_") {
            let _ = writeln!(out, "{key};");
        }
    }
    for def in all_type_defs.values() {
        out.push_str(def);
        out.push('\n');
    }
    for h in all_inline_helpers.values() {
        out.push_str(h);
        out.push('\n');
    }
    for sym in &panic_trap_stubs {
        let _ = writeln!(out, "#define {sym}(...) (__builtin_trap())");
    }
    for sym in &stubbed_unlinked {
        let _ = writeln!(out, "#define {sym}(...) (__hoz_wasm_unlinked_hit())");
    }
    for proto in &linked_protos {
        out.push_str(proto);
        out.push('\n');
    }
    for (_, mline) in &root_unit.global_macros {
        out.push_str(mline);
        out.push('\n');
    }
    out.push_str(&root_unit.fn_body);
    out.push('\n');
    for (ident, _) in &root_unit.global_macros {
        let _ = writeln!(out, "#undef {ident}");
    }
    for (gmacros, body) in &linked_units {
        for (_, mline) in gmacros {
            out.push_str(mline);
            out.push('\n');
        }
        out.push_str(body);
        out.push('\n');
        for (ident, _) in gmacros {
            let _ = writeln!(out, "#undef {ident}");
        }
    }
    let _ = unlinked_direct_missing;
    let remaining_unlinked: Vec<String> = stubbed_unlinked.into_iter().collect();
    let _ = unlinked_has_import;
    (
        out,
        remaining_unlinked,
        uses_mem,
        uses_globals,
        has_unmapped_global_array,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_and_run_wasm_c(
    cand_src: &str,
    fallback_src: Option<&str>,
    sig: &ParsedSignature,
    params: &[WasmOracleValKind],
    results: &[WasmOracleValKind],
    vectors: &[Vec<u64>],
    mem_hash_len: usize,
    bb_count: usize,
    timeout: Duration,
) -> Result<(Vec<Option<WasmVecRun>>, Vec<usize>), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let cand_c = dir.path().join("cand.c");
    let cand_o = dir.path().join("cand.o");
    std::fs::write(&cand_c, cand_src).map_err(|e| e.to_string())?;

    let mut comp_cmd = Command::new("cc");
    comp_cmd.args([
        "-std=gnu11",
        "-O1",
        "-ftrivial-auto-var-init=zero",
        "-c",
        cand_c.to_str().unwrap_or_default(),
        "-o",
        cand_o.to_str().unwrap_or_default(),
    ]);
    let mut comp = run_command_with_timeout(&mut comp_cmd, dir.path(), "wasm_cand_cc", timeout)?;
    if !comp.success
        && let Some(fb) = fallback_src
    {
        std::fs::write(&cand_c, fb).map_err(|e| e.to_string())?;
        let mut retry_cmd = Command::new("cc");
        retry_cmd.args([
            "-std=gnu11",
            "-O1",
            "-ftrivial-auto-var-init=zero",
            "-c",
            cand_c.to_str().unwrap_or_default(),
            "-o",
            cand_o.to_str().unwrap_or_default(),
        ]);
        comp = run_command_with_timeout(&mut retry_cmd, dir.path(), "wasm_cand_cc_fb", timeout)?;
    }
    if !comp.success {
        return Err(extract_primary_compiler_error(&comp.stderr));
    }

    let proto = if params.is_empty() {
        "void".to_owned()
    } else {
        params
            .iter()
            .copied()
            .map(wasm_val_c_type)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let ret2_info = wasm_ret2_typedef_and_name(results);
    let ret_c = if let Some((ref nm, _)) = ret2_info {
        nm.as_str()
    } else {
        results.first().copied().map_or("void", wasm_val_c_type)
    };
    let mut call_args = Vec::with_capacity(params.len());
    for (p, &kind) in params.iter().enumerate() {
        match kind {
            WasmOracleValKind::I32 => call_args.push(format!("(uint32_t)vecs[k][{p}]")),
            WasmOracleValKind::I64 => call_args.push(format!("vecs[k][{p}]")),
            WasmOracleValKind::F32 => {
                call_args.push(format!("hoz_bits_to_f32((uint32_t)vecs[k][{p}])"))
            }
            WasmOracleValKind::F64 => call_args.push(format!("hoz_bits_to_f64(vecs[k][{p}])")),
        }
    }
    let call_expr = format!("{}({})", sig.fn_sym, call_args.join(", "));
    let extract_val = |expr: &str, kind: WasmOracleValKind, dst: &str| match kind {
        WasmOracleValKind::I32 => format!("{dst} = (uint64_t)(uint32_t)({expr});"),
        WasmOracleValKind::I64 => format!("{dst} = (uint64_t)({expr});"),
        WasmOracleValKind::F32 => {
            format!(
                "{{ float _fr = {expr}; {dst} = (uint64_t)hoz_canon_f32(hoz_f32_to_bits(_fr)); }}"
            )
        }
        WasmOracleValKind::F64 => {
            format!("{{ double _dr = {expr}; {dst} = hoz_canon_f64(hoz_f64_to_bits(_dr)); }}")
        }
    };
    let (call_stmt, print_stmt) = match results {
        [] => (
            format!("{call_expr};"),
            "printf(\"OK %d %016llx %016llx\\n\", k, (unsigned long long)raw_ret, (unsigned long long)h);".to_owned(),
        ),
        [k0] => (
            extract_val(&call_expr, *k0, "raw_ret"),
            "printf(\"OK %d %016llx %016llx\\n\", k, (unsigned long long)raw_ret, (unsigned long long)h);".to_owned(),
        ),
        [k0, k1] => {
            let rname = ret2_info
                .as_ref()
                .map(|(n, _)| n.as_str())
                .unwrap_or("wasm_ret_u32_u32_t");
            (
                format!(
                    "{{ {rname} _rv = {call_expr}; {} {} }}",
                    extract_val("_rv.r0", *k0, "raw_ret"),
                    extract_val("_rv.r1", *k1, "raw_ret_hi")
                ),
                "printf(\"OK2 %d %016llx %016llx %016llx\\n\", k, (unsigned long long)raw_ret, (unsigned long long)raw_ret_hi, (unsigned long long)h);".to_owned(),
            )
        }
        _ => return Err("wasm_multivalue_unsupported".to_owned()),
    };

    let arity_dim = params.len().max(1);
    let mut drv = String::with_capacity(4096);
    drv.push_str(
        "#define _GNU_SOURCE\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <setjmp.h>\n#include <signal.h>\n#include <unistd.h>\n",
    );
    if let Some((_, ref def)) = ret2_info {
        drv.push_str(def);
        drv.push('\n');
    }
    let _ = writeln!(drv, "extern {ret_c} {}({proto});", sig.fn_sym);
    drv.push_str("extern size_t __hoz_wasm_mem_size;\nextern uint8_t __hoz_wasm_mem[];\nextern uint8_t __hoz_wasm_bb[];\nextern void __hoz_wasm_reset_state(void);\n");
    drv.push_str(SANDBOX_HELPERS_C);
    drv.push_str("uintptr_t __hoz_wasm_unlinked_hit(void) { siglongjmp(hoz_jmp, 2); return 0; }\n");
    drv.push_str(C_VECTOR_SEED_HELPERS);
    let _ = writeln!(
        drv,
        "static const uint64_t vecs[{}][{arity_dim}] = {{",
        vectors.len().max(1)
    );
    if vectors.is_empty() {
        drv.push_str("    {0},\n");
    } else {
        for row in vectors {
            drv.push_str("    {");
            if row.is_empty() {
                drv.push_str("0,");
            } else {
                for &val in row {
                    let _ = write!(drv, "0x{val:016x}ULL,");
                }
            }
            drv.push_str("},\n");
        }
    }
    drv.push_str("};\n");
    let _ = writeln!(
        drv,
        "static int hoz_run_child(void) {{\n    setvbuf(stdout, NULL, _IONBF, 0);\n    setvbuf(stderr, NULL, _IONBF, 0);\n#ifdef __linux__\n    if (hoz_apply_rlimits((rlim_t)(512ULL * 1024ULL * 1024ULL)) != 0) return 4;\n#endif\n    hoz_install_trap_signals();\n#ifdef __linux__\n    if (hoz_install_compute_seccomp(0) != 0) return 4;\n#endif\n    memset(__hoz_wasm_bb, 0, {0}u);\n    for (int k = 0; k < {1}; k++) {{\n        __hoz_wasm_reset_state();\n        int _jv = sigsetjmp(hoz_jmp, 1);\n        if (_jv != 0) {{ hoz_jmp_armed = 0; alarm(0); printf(\"%s %d\\n\", (_jv == 2) ? \"UNLINKED\" : \"TRAP\", k); fflush(stdout); continue; }}\n        hoz_jmp_armed = 1;\n        alarm(1);\n        uint64_t raw_ret = 0, raw_ret_hi = 0;\n        {call_stmt}\n        (void)raw_ret_hi;\n        alarm(0);\n        hoz_jmp_armed = 0;\n        uint64_t h = 0xcbf29ce484222325ULL;\n        if ({mem_hash_len}u > 0u) {{ size_t n = (__hoz_wasm_mem_size < {mem_hash_len}u) ? __hoz_wasm_mem_size : {mem_hash_len}u; h = hoz_fnv1a_64(__hoz_wasm_mem, n, h); }}\n        {print_stmt}\n        fflush(stdout);\n    }}\n    printf(\"COV\");\n    for (size_t b = 0; b < {0}u; b++) {{ if (__hoz_wasm_bb[b]) printf(\" %zu\", b); }}\n    printf(\"\\n\");\n    fflush(stdout);\n    return 0;\n}}\nint main(void) {{ HOZ_FORK_RUN(hoz_run_child()); }}\n",
        bb_count.max(1),
        vectors.len()
    );

    let drv_c = dir.path().join("driver.c");
    let drv_bin = dir.path().join("driver");
    std::fs::write(&drv_c, drv).map_err(|e| e.to_string())?;
    let mut link_cmd = Command::new("cc");
    link_cmd.args([
        "-std=gnu11",
        "-O1",
        "-fno-builtin",
        drv_c.to_str().unwrap_or_default(),
        cand_o.to_str().unwrap_or_default(),
        "-lm",
        "-o",
        drv_bin.to_str().unwrap_or_default(),
    ]);
    let link = run_command_with_timeout(&mut link_cmd, dir.path(), "wasm_drv_link", timeout)?;
    if !link.success {
        return Err(extract_primary_compiler_error(&link.stderr));
    }

    let mut run_cmd = Command::new(&drv_bin);
    let mut covered_blocks = Vec::new();
    let mut parsed =
        match run_command_with_timeout(&mut run_cmd, dir.path(), "wasm_drv_run", timeout) {
            Ok(run) => {
                for line in run.stdout.lines() {
                    if let Some(rest) = line.strip_prefix("COV") {
                        for tok in rest.split_whitespace() {
                            if let Ok(idx) = tok.parse::<usize>()
                                && idx < bb_count
                            {
                                covered_blocks.push(idx);
                            }
                        }
                    }
                }
                let mut p = parse_wasm_runner_stdout(&run.stdout, vectors.len());
                if !run.success {
                    for slot in &mut p {
                        if slot.is_none() {
                            *slot = Some(WasmVecRun::Trap);
                        }
                    }
                }
                p
            }
            Err(e) if e.contains("timed out") => vec![Some(WasmVecRun::Trap); vectors.len()],
            Err(e) => return Err(e),
        };
    if results.len() == 1 && !sig.ret_is_ptr {
        for item in parsed.iter_mut().flatten() {
            if let WasmVecRun::Ok { ret, .. } = item {
                *ret = mask_for_bits(sig.ret_bits, *ret);
            }
        }
    }
    Ok((parsed, covered_blocks))
}

#[allow(clippy::too_many_arguments)]
fn certify_wasm_c_body(
    analysis: Option<&Analysis>,
    types: Option<&TypeLibrary>,
    wasm_oracle: &WasmCertifyOracle,
    wasm_info: &zeus_core::arch::WasmModuleInfo,
    va_str: String,
    fn_name: String,
    export_name: &str,
    params: &[WasmOracleValKind],
    results: &[WasmOracleValKind],
    c_body: &str,
    c_body_inst: Option<&str>,
    count: usize,
    total_blocks: usize,
    all_block_vas: &[u64],
    has_decompile_incomplete: bool,
    mut blind_spots: Vec<String>,
    timeout: Duration,
    started: Instant,
) -> CertifyFunctionResult {
    let Some(sig) = parse_c_signature(c_body) else {
        blind_spots.push("unparseable_c_signature".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    };
    let is_void = results.is_empty();
    let missing_return = !is_void && !c_body.contains("return ") && !c_body.contains("return;");
    if missing_return {
        blind_spots.push("missing_return_in_non_void_body".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }
    if c_body.contains("wasm_table_set(")
        || c_body.contains("wasm_table_get(")
        || c_body.contains("wasm_table_grow(")
        || c_body.contains("wasm_table_size(")
        || c_body.contains("opaque(")
        || c_body.contains("unlifted(")
    {
        blind_spots.push("unmodeled_decompiler_intrinsic".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }

    let init_mem_res = wasm_oracle
        .initial_memory_snapshot(WASM_ORACLE_MAX_MEM_SNAPSHOT, WASM_ORACLE_FUEL_PER_VECTOR);
    let init_mem = match init_mem_res {
        Ok(m) => m,
        Err(e) => {
            blind_spots.push(e);
            return unchecked_early(
                va_str,
                fn_name,
                total_blocks,
                all_block_vas,
                blind_spots,
                started,
            );
        }
    };

    let (cand_src, unlinked_callees, uses_mem, uses_globals, has_unmapped_global_array) =
        prepare_wasm_cand_c(
            analysis,
            types,
            wasm_info,
            c_body,
            &sig,
            results,
            init_mem.as_deref(),
            all_block_vas.len(),
            timeout,
        );
    let cand_inst_src = c_body_inst.map(|inst| {
        prepare_wasm_cand_c(
            analysis,
            types,
            wasm_info,
            inst,
            &sig,
            results,
            init_mem.as_deref(),
            all_block_vas.len(),
            timeout,
        )
        .0
    });
    if is_void && !uses_mem && !uses_globals {
        blind_spots.push("trivially_empty_void:no_observable_return_or_pointer_output".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }
    if [
        "v128_", "i8x16_", "i16x8_", "i32x4_", "i64x2_", "f32x4_", "f64x2_",
    ]
    .iter()
    .any(|prefix| c_body.contains(prefix))
    {
        blind_spots.push("wasm_simd_unsupported_in_certify_c_harness".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }
    if uses_mem && init_mem.is_none() && is_void {
        blind_spots.push("wasm_memory_not_exported".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }
    if has_unmapped_global_array {
        blind_spots.push("wasm_unmodeled_global_array".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }

    let check_mem_hash = init_mem.is_some() && (uses_mem || is_void);
    let mem_hash_len = if check_mem_hash {
        init_mem
            .as_deref()
            .map_or(0, |m| m.len().min(WASM_ORACLE_MEM_HASH_CAP))
    } else {
        0
    };
    let vectors = generate_wasm_vectors(params, count);
    let oracle_outcomes = match wasm_oracle.run_export_vectors(
        export_name,
        params,
        results,
        &vectors,
        WASM_ORACLE_FUEL_PER_VECTOR,
        mem_hash_len,
    ) {
        Ok(o) => o,
        Err(e) => {
            blind_spots.push(e);
            return unchecked_early(
                va_str,
                fn_name,
                total_blocks,
                all_block_vas,
                blind_spots,
                started,
            );
        }
    };
    if oracle_outcomes.iter().any(|o| {
        matches!(
            o,
            WasmOracleOutcome::Trap {
                host_import_called: true,
                ..
            }
        )
    }) {
        blind_spots.push("requires_host_imports".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }
    if oracle_outcomes.iter().any(|o| {
        matches!(
            o,
            WasmOracleOutcome::Trap {
                fuel_exhausted: true,
                ..
            }
        )
    }) {
        blind_spots.push("wasm_fuel_exhausted".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            all_block_vas,
            blind_spots,
            started,
        );
    }

    let (primary_src, fb_src) = match cand_inst_src.as_deref() {
        Some(inst) => (inst, Some(cand_src.as_str())),
        None => (cand_src.as_str(), None),
    };
    let (c_vecs, covered_indices) = match compile_and_run_wasm_c(
        primary_src,
        fb_src,
        &sig,
        params,
        results,
        &vectors,
        mem_hash_len,
        all_block_vas.len(),
        timeout,
    ) {
        Ok(v) => v,
        Err(err) => {
            let mut res = CertifyFunctionResult {
                va: va_str,
                name: fn_name,
                grade: CertifyGrade::CompileFailed,
                reason: String::new(),
                agreed_vectors: 0,
                tested_vectors: 0,
                reached_blocks: 0,
                total_blocks,
                unreached_block_vas: fmt_block_vas(all_block_vas, None),
                oracles_used: vec!["wasmi".to_owned()],
                self_referential_oracle: false,
                blind_spots,
                mismatch: None,
                compile_error: Some(err),
                elapsed_ms: started.elapsed().as_millis() as u64,
            };
            res.reason = summarize_certify_reason(&res);
            return res;
        }
    };
    let covered_vas: BTreeSet<u64> = covered_indices
        .into_iter()
        .filter_map(|i| all_block_vas.get(i).copied())
        .collect();
    let reached_blocks = covered_vas.len();

    let mut res = CertifyFunctionResult {
        va: va_str,
        name: fn_name,
        grade: CertifyGrade::Unchecked,
        reason: String::new(),
        agreed_vectors: 0,
        tested_vectors: 0,
        reached_blocks,
        total_blocks,
        unreached_block_vas: fmt_block_vas(all_block_vas, Some(&covered_vas)),
        oracles_used: vec!["wasmi".to_owned()],
        self_referential_oracle: false,
        blind_spots,
        mismatch: None,
        compile_error: None,
        elapsed_ms: 0,
    };

    if c_vecs
        .iter()
        .any(|v| matches!(v, Some(WasmVecRun::Unlinked)))
    {
        let has_import = unlinked_callees
            .iter()
            .any(|c| is_wasm_host_import_ident(wasm_info, c));
        res.blind_spots.push(
            if has_import {
                "requires_host_imports"
            } else {
                "wasm_calls_unlinked_functions"
            }
            .into(),
        );
        res.reason = summarize_certify_reason(&res);
        res.elapsed_ms = started.elapsed().as_millis() as u64;
        return res;
    }

    let canon_val = |raw: u64, kind: Option<WasmOracleValKind>| match kind {
        None => 0,
        Some(WasmOracleValKind::I32) => u64::from(raw as u32),
        Some(WasmOracleValKind::I64) => raw,
        Some(WasmOracleValKind::F32) => u64::from(canon_f32_bits_rs(raw as u32)),
        Some(WasmOracleValKind::F64) => canon_f64_bits_rs(raw),
    };

    let mut ok_agreed = 0usize;
    for (k, outcome) in oracle_outcomes.iter().enumerate() {
        let c_out = c_vecs.get(k).copied().flatten();
        match (*outcome, c_out) {
            (
                WasmOracleOutcome::Ok {
                    ret_bits: o_ret,
                    ret_bits_hi: o_ret_hi,
                    mem_hash: o_hash,
                },
                Some(WasmVecRun::Ok {
                    ret: c_ret_raw,
                    ret_hi: c_ret_hi_raw,
                    buf_hash: c_hash,
                }),
            ) => {
                res.tested_vectors += 1;
                let c_ret = canon_val(c_ret_raw, results.first().copied());
                let c_ret_hi = results
                    .get(1)
                    .copied()
                    .map(|k1| canon_val(c_ret_hi_raw.unwrap_or(0), Some(k1)));
                if c_ret != o_ret || c_ret_hi != o_ret_hi || (check_mem_hash && c_hash != o_hash) {
                    if !has_decompile_incomplete {
                        res.grade = CertifyGrade::Differs;
                        res.mismatch = Some(CertifyMismatch {
                            vector: k,
                            oracle: "wasmi".to_owned(),
                            reason: if results.len() == 2 {
                                format!(
                                    "c=(r0=0x{c_ret:x}, r1=0x{:x}, hash=0x{c_hash:x}) vs wasmi=(r0=0x{o_ret:x}, r1=0x{:x}, hash=0x{o_hash:x})",
                                    c_ret_hi.unwrap_or(0),
                                    o_ret_hi.unwrap_or(0)
                                )
                            } else {
                                format!(
                                    "c=(ret=0x{c_ret:x}, hash=0x{c_hash:x}) vs wasmi=(ret=0x{o_ret:x}, hash=0x{o_hash:x})"
                                )
                            },
                        });
                    }
                    res.reason = summarize_certify_reason(&res);
                    res.elapsed_ms = started.elapsed().as_millis() as u64;
                    return res;
                }
                res.agreed_vectors += 1;
                ok_agreed += 1;
            }
            (
                WasmOracleOutcome::Trap {
                    fuel_exhausted: true,
                    ..
                },
                _,
            ) => {
                // Do not treat an oracle fuel timeout as a real WebAssembly trap or agreement.
                res.blind_spots.push("wasmi_fuel_exhausted".into());
                res.reason = summarize_certify_reason(&res);
                res.elapsed_ms = started.elapsed().as_millis() as u64;
                return res;
            }
            (WasmOracleOutcome::Trap { .. }, Some(WasmVecRun::Trap) | None) => {
                res.tested_vectors += 1;
                res.agreed_vectors += 1;
            }
            (WasmOracleOutcome::Trap { .. }, Some(WasmVecRun::Ok { ret: c_ret, .. })) => {
                res.tested_vectors += 1;
                if !has_decompile_incomplete {
                    res.grade = CertifyGrade::Differs;
                    res.mismatch = Some(CertifyMismatch {
                        vector: k,
                        oracle: "wasmi".to_owned(),
                        reason: format!("compiled C returned 0x{c_ret:x} while wasmi trapped"),
                    });
                }
                res.reason = summarize_certify_reason(&res);
                res.elapsed_ms = started.elapsed().as_millis() as u64;
                return res;
            }
            (
                WasmOracleOutcome::Ok {
                    ret_bits: o_ret, ..
                },
                Some(WasmVecRun::Trap) | None,
            ) => {
                res.tested_vectors += 1;
                if !has_decompile_incomplete {
                    res.grade = CertifyGrade::Differs;
                    res.mismatch = Some(CertifyMismatch {
                        vector: k,
                        oracle: "wasmi".to_owned(),
                        reason: format!(
                            "compiled C trapped/aborted while wasmi returned 0x{o_ret:x}"
                        ),
                    });
                }
                res.reason = summarize_certify_reason(&res);
                res.elapsed_ms = started.elapsed().as_millis() as u64;
                return res;
            }
            (_, Some(WasmVecRun::Unlinked)) => {
                res.blind_spots.push("wasm_calls_unlinked_functions".into());
                res.reason = summarize_certify_reason(&res);
                res.elapsed_ms = started.elapsed().as_millis() as u64;
                return res;
            }
        }
    }

    res.grade = if ok_agreed > 0 && res.agreed_vectors == count && !has_decompile_incomplete {
        CertifyGrade::Agrees
    } else {
        if ok_agreed == 0 {
            res.blind_spots
                .push("all_oracle_vectors_trapped_or_step_limited".into());
        }
        CertifyGrade::Unchecked
    };
    res.reason = summarize_certify_reason(&res);
    res.elapsed_ms = started.elapsed().as_millis() as u64;
    res
}

fn certify_one_wasm_function(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    va: u64,
    count: usize,
    wasm_oracle: Option<&WasmCertifyOracle>,
    oracle_note: Option<&str>,
    timeout: Duration,
) -> CertifyFunctionResult {
    let started = Instant::now();
    let va_str = format!("0x{va:X}");
    let fn_name = analysis
        .functions
        .iter()
        .find(|f| f.start == va)
        .map(|f| f.name.clone())
        .or_else(|| analysis.display_name(va).map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("sub_{va:X}"));
    let mut blind_spots = Vec::new();
    if let Some(n) = oracle_note {
        blind_spots.push(n.to_owned());
    }
    let Some(wasm_oracle) = wasm_oracle else {
        if blind_spots.is_empty() {
            blind_spots.push("wasmi_oracle_unavailable".into());
        }
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    };
    let Some(wasm_info) = analysis.layout.wasm.as_deref() else {
        blind_spots.push("missing_wasm_layout".into());
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    };
    let Some(wf) = wasm_info.functions.iter().find(|f| f.va == va) else {
        blind_spots.push("wasm_function_not_found".into());
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    };
    let Some(export_name) = wasm_info
        .exports
        .iter()
        .find(|e| e.kind == 0 && e.index == wf.func_idx)
        .map(|e| e.name.as_str())
    else {
        blind_spots.push("wasm_function_not_exported".into());
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    };
    let Some(wty) = wasm_info.types.get(wf.type_idx as usize) else {
        blind_spots.push("wasm_missing_func_type".into());
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    };
    if wty.params.len() > MAX_CERTIFY_ARITY {
        blind_spots.push(format!("arity_exceeds_8:{}", wty.params.len()));
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    }
    if wty.results.len() > 2 {
        blind_spots.push("wasm_multivalue_unsupported".into());
        return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
    }
    let mut params = Vec::with_capacity(wty.params.len());
    for &vt in &wty.params {
        match wasm_val_kind_from_core(vt) {
            Ok(k) => params.push(k),
            Err(tag) => {
                blind_spots.push(tag.into());
                return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
            }
        }
    }
    let mut results = Vec::with_capacity(wty.results.len());
    for &vt in &wty.results {
        match wasm_val_kind_from_core(vt) {
            Ok(k) => results.push(k),
            Err(tag) => {
                blind_spots.push(tag.into());
                return unchecked_early(va_str, fn_name, 0, &[], blind_spots, started);
            }
        }
    }

    let (total_blocks, all_block_vas) = if let Some(func) =
        analysis.functions.iter().find(|f| f.start == va)
        && let Ok(graph) = Graph::for_pseudocode(analysis, func)
    {
        let blocks: Vec<u64> = graph.nodes.iter().map(|n| n.address).collect();
        (blocks.len(), blocks)
    } else {
        (0, Vec::new())
    };

    let decomp_deadline = u64::try_from(timeout.as_millis())
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(5_000);
    let decomp = match decompile_ssa_with_options(
        analysis,
        va,
        types,
        None,
        None,
        None,
        DecompileOptions {
            inline_rodata_arrays: true,
            emit_stage_lines: false,
            deadline_ms: Some(decomp_deadline),
            ..DecompileOptions::default()
        },
    ) {
        Ok(res) => res,
        Err(err) => {
            blind_spots.push(format!("decompile_error:{err}"));
            return unchecked_early(
                va_str,
                fn_name,
                total_blocks,
                &all_block_vas,
                blind_spots,
                started,
            );
        }
    };

    let mut has_decompile_incomplete = false;
    if decomp.status == DecompileStatus::BudgetExceeded {
        has_decompile_incomplete = true;
        blind_spots.push("budget_exceeded".into());
    } else if decomp.status == DecompileStatus::Partial {
        has_decompile_incomplete = true;
        if let Some(reason) = decomp.budget_reason.as_deref() {
            for part in reason.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                if !blind_spots.iter().any(|existing| existing == part) {
                    blind_spots.push(part.to_owned());
                }
            }
        }
    }
    if decomp.provenance.summary.unaccounted > 0 {
        has_decompile_incomplete = true;
        let tag = format!(
            "unaccounted_instructions:{}",
            decomp.provenance.summary.unaccounted
        );
        if !blind_spots.iter().any(|existing| existing == &tag) {
            blind_spots.push(tag);
        }
    }
    if decomp.provenance.summary.opaque > 0 {
        has_decompile_incomplete = true;
        let tag = format!("opaque_instructions:{}", decomp.provenance.summary.opaque);
        if !blind_spots.iter().any(|existing| existing == &tag) {
            blind_spots.push(tag);
        }
    }

    let c_body = decomp.pseudocode.text(&fn_name);
    let c_body_inst = instrument_wasm_bb_lines(&decomp.pseudocode, &fn_name, &all_block_vas);
    certify_wasm_c_body(
        Some(analysis),
        types,
        wasm_oracle,
        wasm_info,
        va_str,
        fn_name,
        export_name,
        &params,
        &results,
        &c_body,
        Some(&c_body_inst),
        count,
        total_blocks,
        &all_block_vas,
        has_decompile_incomplete,
        blind_spots,
        timeout,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
fn certify_one_function(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    va: u64,
    count: usize,
    steps: u64,
    oracle_mode: OracleMode,
    native_runner: Option<&NativeOracleRunner>,
    native_note: Option<&str>,
    timeout: Duration,
) -> CertifyFunctionResult {
    let started = Instant::now();
    let va_str = format!("0x{va:X}");
    let fn_name = analysis
        .functions
        .iter()
        .find(|f| f.start == va)
        .map(|f| f.name.clone())
        .or_else(|| analysis.display_name(va).map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("sub_{va:X}"));

    let (total_blocks, all_block_vas) = if let Some(func) =
        analysis.functions.iter().find(|f| f.start == va)
        && let Ok(graph) = Graph::for_pseudocode(analysis, func)
    {
        let blocks: Vec<u64> = graph.nodes.iter().map(|n| n.address).collect();
        (blocks.len(), blocks)
    } else {
        (0, Vec::new())
    };

    let mut blind_spots = Vec::new();
    if let Some(n) = native_note {
        blind_spots.push(n.to_owned());
    }

    let is_plt_stub = fn_name.ends_with("@plt")
        || analysis
            .layout
            .section(va)
            .is_some_and(|s| matches!(s.name.as_str(), ".plt" | ".plt.sec" | ".plt.got"));
    if is_plt_stub {
        blind_spots.push("plt_trampoline_stub".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            &all_block_vas,
            blind_spots,
            started,
        );
    }

    let use_native = native_runner.is_some() && oracle_mode != OracleMode::Zir;
    let decomp_deadline = u64::try_from(timeout.as_millis())
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(5_000);
    let decomp = match decompile_ssa_with_options(
        analysis,
        va,
        types,
        None,
        None,
        None,
        DecompileOptions {
            inline_rodata_arrays: !use_native,
            emit_stage_lines: false,
            deadline_ms: Some(decomp_deadline),
            ..DecompileOptions::default()
        },
    ) {
        Ok(res) => res,
        Err(err) => {
            blind_spots.push(format!("decompile_error:{err}"));
            return unchecked_early(
                va_str,
                fn_name,
                total_blocks,
                &all_block_vas,
                blind_spots,
                started,
            );
        }
    };

    let mut has_decompile_incomplete = false;
    if decomp.status == DecompileStatus::BudgetExceeded {
        has_decompile_incomplete = true;
        blind_spots.push("budget_exceeded".into());
    } else if decomp.status == DecompileStatus::Partial {
        has_decompile_incomplete = true;
        if let Some(reason) = decomp.budget_reason.as_deref() {
            for part in reason.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                if !blind_spots.iter().any(|existing| existing == part) {
                    blind_spots.push(part.to_owned());
                }
            }
        }
    }
    if decomp.provenance.summary.unaccounted > 0 {
        has_decompile_incomplete = true;
        let tag = format!(
            "unaccounted_instructions:{}",
            decomp.provenance.summary.unaccounted
        );
        if !blind_spots.iter().any(|existing| existing == &tag) {
            blind_spots.push(tag);
        }
    }
    if decomp.provenance.summary.opaque > 0 {
        has_decompile_incomplete = true;
        let tag = format!("opaque_instructions:{}", decomp.provenance.summary.opaque);
        if !blind_spots.iter().any(|existing| existing == &tag) {
            blind_spots.push(tag);
        }
    }

    let c_body = decomp.pseudocode.text(&fn_name);

    let Some(mut sig) = parse_c_signature(&c_body) else {
        blind_spots.push("unparseable_c_signature".into());
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            &all_block_vas,
            blind_spots,
            started,
        );
    };

    let fp_abi_supported = matches!(
        analysis.layout.architecture,
        Architecture::X86_64 | Architecture::Arm64
    );
    if sig.params.len() > MAX_CERTIFY_ARITY || (sig.has_float && !fp_abi_supported) {
        if sig.params.len() > MAX_CERTIFY_ARITY {
            blind_spots.push(format!("arity_exceeds_8:{}", sig.params.len()));
        }
        if sig.has_float && !fp_abi_supported {
            blind_spots.push("floating_point_abi_unsupported".into());
        }
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            &all_block_vas,
            blind_spots,
            started,
        );
    }

    promote_ptr_like_int_params(&c_body, &mut sig);
    let ptr_bytes = u64::from(analysis.layout.bits / 8).max(4);
    let graph =
        extract_pointer_graph_with_analysis(&c_body, &sig, types, ptr_bytes, Some(analysis));
    let mut prepared = prepare_cand_c(analysis, &c_body, &sig, use_native);
    let missing_return = sig.ret_kind != ReturnKind::Void
        && !c_body.contains("return ")
        && !c_body.contains("return;");
    if c_body.contains("static fn_ptr_t g_")
        || (c_body.contains("(*field_") && c_body.contains("static struct "))
    {
        blind_spots.push("global_fn_ptr_table_unmodeled".into());
    }
    let returns_named_ext_global = c_body.lines().any(|ln| {
        let Some(rest) = ln.trim().strip_prefix("extern uint8_t ") else {
            return false;
        };
        rest.trim_end_matches(';').split(',').any(|part| {
            let ident = part.trim().trim_end_matches("[]").trim();
            !ident.is_empty()
                && (c_body.contains(&format!("return (uintptr_t){ident};"))
                    || c_body.contains(&format!("return (uintptr_t)({ident}"))
                    || c_body.contains(&format!("return {ident};")))
        })
    });
    if c_body.contains("return (uintptr_t)g_")
        || returns_named_ext_global
        || (c_body.contains("return ")
            && [
                "(uintptr_t)(\"",
                "(uintptr_t)\"",
                "(uint8_t *)\"",
                "(uint8_t *)(\"",
                "(int8_t *)\"",
                "(int8_t *)(\"",
                "(char *)\"",
                "(char *)(\"",
                "(const char *)\"",
                "(const char *)(\"",
                "(const uint8_t *)\"",
                "(const uint8_t *)(\"",
                "(void *)\"",
                "(void *)(\"",
            ]
            .iter()
            .any(|pat| c_body.contains(pat)))
    {
        blind_spots.push("returns_relocated_global_address".into());
    }
    if c_body.contains("__tls_get_addr(")
        || c_body.contains("return (uintptr_t)__hoz_tls_blk")
        || c_body.contains("return tp")
        || c_body.contains("return tpidr_el0")
        || c_body.contains("return fs_base")
        || c_body.contains("return gs_base")
    {
        blind_spots.push("aslr_pointer_return".into());
    }
    let is_zero_effect_unresolved_stub = c_body.contains("// return value unresolved")
        && !sig.param_is_ptr.iter().any(|&p| p)
        && !prepared.native_global_binds.iter().any(|g| g.is_writable)
        && {
            let mut saw_unresolved_ret = false;
            let mut only_empty_stmts = true;
            if let Some(open) = c_body.find('{')
                && let Some(close) = c_body.rfind('}')
                && open < close
            {
                for raw in c_body[open + 1..close].lines() {
                    let st = raw.trim();
                    if st.is_empty() || st.starts_with("//") {
                        continue;
                    }
                    if let Some(rest) = st.strip_prefix("return ")
                        && let Some((val, _comment)) = rest.split_once("// return value unresolved")
                    {
                        let v = val.trim().trim_end_matches(';').trim();
                        if matches!(v, "rax" | "eax" | "x0" | "w0" | "r0" | "v0" | "0")
                            || v.strip_prefix("0x")
                                .and_then(|h| u64::from_str_radix(h, 16).ok())
                                .is_some_and(|va| {
                                    analysis.layout.sections.iter().any(|s| {
                                        s.address > 0
                                            && va >= s.address
                                            && va <= s.address.saturating_add(s.size)
                                    })
                                })
                        {
                            saw_unresolved_ret = true;
                            continue;
                        }
                    }
                    let is_zero_reg_decl = (st.starts_with("uintptr_t ")
                        || st.starts_with("uint64_t ")
                        || st.starts_with("uint32_t ")
                        || st.starts_with("int32_t ")
                        || st.starts_with("int64_t "))
                        && st.ends_with("= 0;");
                    if !is_zero_reg_decl {
                        only_empty_stmts = false;
                        break;
                    }
                }
            } else {
                only_empty_stmts = false;
            }
            saw_unresolved_ret && only_empty_stmts
        };
    if is_zero_effect_unresolved_stub {
        blind_spots.push("unresolved_return_register".into());
    }
    let has_raw_va_jump = c_body.contains("((void (*)(void))(uintptr_t)0x");
    let has_direct_syscall = c_body.contains("extern int64_t sys_")
        || c_body.contains("x86_syscall(")
        || c_body.contains("arm64_svc(");
    if prepared.has_unmodeled_intrinsic
        || missing_return
        || has_raw_va_jump
        || has_direct_syscall
        || is_zero_effect_unresolved_stub
    {
        if prepared.has_unmodeled_intrinsic {
            blind_spots.push("unmodeled_decompiler_intrinsic".into());
        }
        if missing_return {
            blind_spots.push("missing_return_in_non_void_body".into());
        }
        if has_raw_va_jump {
            blind_spots.push("raw_va_external_jump_unmodeled".into());
        }
        if has_direct_syscall {
            blind_spots.push("direct_kernel_syscall".into());
        }
        return unchecked_early(
            va_str,
            fn_name,
            total_blocks,
            &all_block_vas,
            blind_spots,
            started,
        );
    }

    let ghash_spec = if use_native {
        global_hash_spec(&prepared.native_global_binds)
    } else {
        String::new()
    };
    let mut native_res = if use_native && let Some(runner) = native_runner {
        run_native_oracle(
            runner,
            va,
            is_thumb_va(analysis, va),
            &sig,
            &graph,
            &ghash_spec,
            count,
            timeout,
        )
        .map(|vecs| (runner.label.as_str(), vecs))
    } else {
        None
    };

    if oracle_mode == OracleMode::Auto
        && use_native
        && native_res
            .as_ref()
            .is_none_or(|(_, vecs)| vecs.iter().all(|v| !matches!(v, Some(VecRun::Ok { .. }))))
    {
        native_res = None;
        prepared = prepare_cand_c(analysis, &c_body, &sig, false);
        blind_spots.push("native_oracle_no_verified_vectors:fell_back_to_zir_stubs".into());
        if prepared.has_unmodeled_intrinsic {
            blind_spots.push("unmodeled_decompiler_intrinsic".into());
            return unchecked_early(
                va_str,
                fn_name,
                total_blocks,
                &all_block_vas,
                blind_spots,
                started,
            );
        }
    }

    let zir_res =
        if matches!(oracle_mode, OracleMode::Native | OracleMode::Qemu) && native_res.is_none() {
            Err("native_oracle_unavailable".into())
        } else {
            run_zir_oracle(
                analysis,
                va,
                &sig,
                &graph,
                &prepared.zir_stubs,
                native_res.is_none(),
                count,
                steps,
            )
        };

    grade_executions(GradeInput {
        va_str,
        name: fn_name,
        count,
        prepared: &prepared,
        sig: &sig,
        graph: &graph,
        native_runner: if native_res.is_some() {
            native_runner
        } else {
            None
        },
        total_blocks,
        all_block_vas: &all_block_vas,
        zir_res,
        native_res,
        has_decompile_incomplete,
        blind_spots,
        timeout,
        started,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[cfg(unix)]
    #[test]
    fn certify_agrees_on_real_o2_stripped_and_catches_injected_bug() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("fn.c");
        let so_path = dir.path().join("fn_stripped.so");
        let c_code = r#"#include <stdint.h>
uint32_t target_fn(uint32_t x, uint32_t y) {
    uint32_t acc = x * 3u + 7u;
    for (uint32_t i = 0; i < (y & 15u); i++) {
        acc = (acc << 3) ^ (acc >> 2) ^ (i + 11u);
    }
    return acc;
}
"#;
        std::fs::write(&src_path, c_code).expect("write fn.c");
        let comp = Command::new("cc")
            .args([
                "-O2",
                "-shared",
                "-fPIC",
                "-fno-stack-protector",
                "-s",
                src_path.to_str().unwrap(),
                "-o",
                so_path.to_str().unwrap(),
            ])
            .status()
            .expect("compile shared lib");
        assert!(comp.success());

        let raw = std::fs::read(&so_path).expect("read .so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze .so");
        let target = analysis
            .functions
            .iter()
            .find(|f| f.name == "target_fn")
            .or_else(|| {
                analysis.functions.iter().find(|f| {
                    !f.name.starts_with('.')
                        && !f.name.starts_with("stub_")
                        && !f.name.ends_with("@plt")
                        && analysis
                            .layout
                            .section(f.start)
                            .is_some_and(|s| s.name == ".text")
                        && f.end.saturating_sub(f.start) >= 16
                })
            })
            .expect("find target function");

        // 1. Default mode: native oracle is disabled (safe by default), self_referential_oracle=true.
        // Soundness invariant: ZIR-only runs MUST be TentativeZirAgrees, never independent Agrees.
        let safe_report = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            &format!("0x{:X}", target.start),
            12,
            20_000,
            1,
            false,
            OracleMode::Auto,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify real function (safe default)");
        assert_eq!(safe_report.total, 1);
        assert!(safe_report.self_referential_oracle);
        assert_eq!(safe_report.oracles_available, vec!["zir_emulator"]);
        assert_eq!(
            safe_report.agrees, 0,
            "self-referential ZIR run must never count in independent agrees: {:?}",
            safe_report.functions
        );
        assert_eq!(
            safe_report.tentative_zir_agrees, 1,
            "expected tentative_zir_agrees on real -O2 function, got: {:?}",
            safe_report.functions
        );
        assert_eq!(
            safe_report.functions[0].grade,
            CertifyGrade::TentativeZirAgrees
        );
        assert!(!safe_report.functions[0].reason.is_empty());
        assert!(safe_report.functions[0].self_referential_oracle);
        assert!(safe_report.functions[0].reached_blocks > 0);
        assert_eq!(safe_report.functions[0].agreed_vectors, 12);

        // 2. Opt-in --unsafe-host-exec mode: sandboxed native oracle runs, self_referential_oracle=false.
        let native_report = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            &format!("0x{:X}", target.start),
            12,
            20_000,
            1,
            true,
            OracleMode::Auto,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify real function (unsafe-host-exec opt-in)");
        assert_eq!(native_report.total, 1);
        assert!(!native_report.self_referential_oracle);
        assert!(native_report.oracles_available.len() >= 2);
        assert_eq!(native_report.agrees, 1, "{:?}", native_report.functions);
        assert_eq!(native_report.tentative_zir_agrees, 0);
        assert!(!native_report.functions[0].reason.is_empty());
        assert!(!native_report.functions[0].self_referential_oracle);

        // 3. Injected bug detection directly through grade_executions
        let decomp = decompile_ssa_with_options(
            &analysis,
            target.start,
            None,
            None,
            None,
            None,
            DecompileOptions {
                inline_rodata_arrays: true,
                ..DecompileOptions::default()
            },
        )
        .expect("decompile");
        let orig_c = decomp.pseudocode.text(&target.name);
        let sig = parse_c_signature(&orig_c).expect("parse sig");
        let bugged_c = orig_c.replacen("return ", "return 1 + ", 1);
        assert_ne!(bugged_c, orig_c);
        let bug_graph = extract_pointer_graph(&bugged_c, &sig, None, 8);
        let bug_prep = prepare_cand_c(&analysis, &bugged_c, &sig, false);
        let zir_res = run_zir_oracle(
            &analysis,
            target.start,
            &sig,
            &bug_graph,
            &bug_prep.zir_stubs,
            true,
            12,
            20_000,
        );
        let graph = Graph::for_pseudocode(&analysis, target).expect("cfg");
        let block_vas: Vec<u64> = graph.nodes.iter().map(|n| n.address).collect();
        let graded = grade_executions(GradeInput {
            va_str: format!("0x{:X}", target.start),
            name: target.name.clone(),
            count: 12,
            prepared: &bug_prep,
            sig: &sig,
            graph: &bug_graph,
            native_runner: None,
            total_blocks: block_vas.len(),
            all_block_vas: &block_vas,
            zir_res,
            native_res: None,
            has_decompile_incomplete: false,
            blind_spots: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            started: Instant::now(),
        });
        assert_eq!(
            graded.grade,
            CertifyGrade::Differs,
            "injected bug must be caught as Differs, got {:?}",
            graded
        );
        assert!(graded.mismatch.is_some());
    }

    #[test]
    fn certify_grading_forbids_agrees_on_void_incomplete_and_partial_traps() {
        let void_sig = ParsedSignature {
            ret_ty: "void".into(),
            fn_sym: "noop".into(),
            params: vec!["uint64_t".into()],
            param_is_ptr: vec![false],
            param_kinds: vec![ParamKind::Int],
            ret_is_ptr: false,
            ret_kind: ReturnKind::Void,
            ret_bits: 0,
            has_float: false,
        };
        let void_c = "void noop(uint64_t arg0) { (void)arg0; }";
        let void_prep = PreparedCand {
            cand_src: format!("{C_CAND_PREAMBLE}\n{void_c}\n"),
            entry_sym: "noop".into(),
            ..PreparedCand::default()
        };
        let empty_graph = PointerGraph::default();
        let void_res = grade_executions(GradeInput {
            va_str: "0x1000".into(),
            name: "noop".into(),
            count: 4,
            prepared: &void_prep,
            sig: &void_sig,
            graph: &empty_graph,
            native_runner: None,
            total_blocks: 1,
            all_block_vas: &[0x1000],
            zir_res: Ok((
                vec![
                    Some(VecRun::Ok {
                        ret: 0,
                        buf_hash: 0xcbf2_9ce4_8422_2325,
                    });
                    4
                ],
                [0x1000].into_iter().collect(),
                vec![0x1000],
            )),
            native_res: None,
            has_decompile_incomplete: false,
            blind_spots: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            started: Instant::now(),
        });
        assert_eq!(void_res.grade, CertifyGrade::Unchecked);
        assert!(
            void_res
                .blind_spots
                .iter()
                .any(|b| b.contains("trivially_empty_void"))
        );

        let arith_sig = ParsedSignature {
            ret_ty: "uint64_t".into(),
            fn_sym: "add1".into(),
            params: vec!["uint64_t".into()],
            param_is_ptr: vec![false],
            param_kinds: vec![ParamKind::Int],
            ret_is_ptr: false,
            ret_kind: ReturnKind::Int,
            ret_bits: 64,
            has_float: false,
        };
        let arith_c = "uint64_t add1(uint64_t arg0) { return arg0 + 1; }";
        let arith_prep = PreparedCand {
            cand_src: format!("{C_CAND_PREAMBLE}\n{arith_c}\n"),
            entry_sym: "add1".into(),
            ..PreparedCand::default()
        };
        let mut ok_vecs = Vec::new();
        for k in 0..4 {
            let x = rust_seed_scalar(k, 0, false);
            ok_vecs.push(Some(VecRun::Ok {
                ret: x.wrapping_add(1),
                buf_hash: 0xcbf2_9ce4_8422_2325,
            }));
        }
        // Incomplete decompilation (BudgetExceeded / opaque / unaccounted) must downgrade to Unchecked.
        let incomplete_res = grade_executions(GradeInput {
            va_str: "0x2000".into(),
            name: "add1".into(),
            count: 4,
            prepared: &arith_prep,
            sig: &arith_sig,
            graph: &empty_graph,
            native_runner: None,
            total_blocks: 1,
            all_block_vas: &[0x2000],
            zir_res: Ok((
                ok_vecs.clone(),
                [0x2000].into_iter().collect(),
                vec![0x2000],
            )),
            native_res: None,
            has_decompile_incomplete: true,
            blind_spots: vec!["opaque_instructions:1".into()],
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            started: Instant::now(),
        });
        assert_eq!(incomplete_res.grade, CertifyGrade::Unchecked);

        // Partial traps (even 1 of 4 trapped) must downgrade to Unchecked, never Agrees.
        let mut partial_vecs = ok_vecs;
        partial_vecs[3] = Some(VecRun::Trap);
        let trap_res = grade_executions(GradeInput {
            va_str: "0x2000".into(),
            name: "add1".into(),
            count: 4,
            prepared: &arith_prep,
            sig: &arith_sig,
            graph: &empty_graph,
            native_runner: None,
            total_blocks: 1,
            all_block_vas: &[0x2000],
            zir_res: Ok((partial_vecs, [0x2000].into_iter().collect(), vec![0x2000])),
            native_res: None,
            has_decompile_incomplete: false,
            blind_spots: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            started: Instant::now(),
        });
        assert_eq!(trap_res.grade, CertifyGrade::Unchecked);
        assert!(
            trap_res
                .blind_spots
                .iter()
                .any(|b| b.contains("oracle_trapped_vectors:1/4"))
        );
    }

    #[test]
    fn certify_cli_rejects_unknown_flags_and_extracts_real_gcc_error() {
        let err = parse_certify_args(
            ["/bin/true", "0x1000", "--bogus-flag"]
                .into_iter()
                .map(OsString::from),
        )
        .err()
        .expect("unknown flag must fail");
        assert!(err.contains("Unknown certify flag"), "{err}");

        let ok = parse_certify_args(
            ["/bin/true", "0x1000", "--unsafe-host-exec", "--json"]
                .into_iter()
                .map(OsString::from),
        )
        .expect("valid flags");
        assert!(ok.unsafe_host_exec);
        assert!(ok.json);

        let gcc_stderr = "/tmp/.tmpXYZ/cand.c: In function 'foo':\n/tmp/.tmpXYZ/cand.c:12:5: error: 'bar' undeclared (first use in this function)\n   12 |     bar();\n";
        let summary = extract_primary_compiler_error(gcc_stderr);
        assert!(summary.contains("error: 'bar' undeclared"), "{summary}");
        assert!(!summary.contains("In function 'foo'"), "{summary}");
    }

    #[cfg(unix)]
    #[test]
    fn certify_expands_win64_mixed_fp_arm64_8arg_fp_and_sysv_ptr_to_float() {
        use zeus_core::arch::{Endian, Section};

        // 1. Synthetic Win64 PE x64 mixed GP + FP + 5th stack arg:
        // double f(int64_t a@rcx, double b@xmm1, int64_t c@r8, double d@xmm3, int64_t e@[rsp+0x28])
        // returns ((double)(a + c + e) + (b + d))
        let win64_code: Vec<u8> = vec![
            0x4C, 0x01, 0xC1, // add rcx, r8
            0x48, 0x03, 0x4C, 0x24, 0x28, // add rcx, [rsp+0x28]
            0xF2, 0x0F, 0x58, 0xCB, // addsd xmm1, xmm3
            0x66, 0x0F, 0x57, 0xC0, // xorpd xmm0, xmm0
            0xF2, 0x48, 0x0F, 0x2A, 0xC1, // cvtsi2sd xmm0, rcx
            0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0, xmm1
            0xC3, // ret
        ];
        let mut pe_layout =
            zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_layout.slice = 0..win64_code.len();
        pe_layout.entry = Some(0x1_4000_1000);
        pe_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1_4000_1000,
            size: win64_code.len() as u64,
            offset: 0,
            file_size: win64_code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let pe_analysis = Analysis::with_layout(Arc::from(win64_code), pe_layout, &mut |_| {});
        let win64_sig = ParsedSignature {
            ret_ty: "double".into(),
            fn_sym: "win64_mixed".into(),
            params: vec![
                "int64_t".into(),
                "double".into(),
                "int64_t".into(),
                "double".into(),
                "int64_t".into(),
            ],
            param_is_ptr: vec![false; 5],
            param_kinds: vec![
                ParamKind::Int,
                ParamKind::Float64,
                ParamKind::Int,
                ParamKind::Float64,
                ParamKind::Int,
            ],
            ret_is_ptr: false,
            ret_kind: ReturnKind::Float64,
            ret_bits: 64,
            has_float: true,
        };
        let empty_graph = PointerGraph::default();
        let t_out = Duration::from_millis(DEFAULT_TIMEOUT_MS);
        let win64_c = "double win64_mixed(int64_t a, double b, int64_t c, double d, int64_t e) { return (double)(a + c + e) + (b + d); }\n";
        let win64_prep = PreparedCand {
            cand_src: format!("{C_CAND_PREAMBLE}\n{win64_c}\n"),
            entry_sym: "win64_mixed".into(),
            ..PreparedCand::default()
        };
        let win64_c_runs =
            compile_and_run_c(&win64_prep, &win64_sig, &empty_graph, 12, None, t_out, None)
                .expect("win64 c runs");
        let (win64_zir, _, _) = run_zir_oracle(
            &pe_analysis,
            0x1_4000_1000,
            &win64_sig,
            &empty_graph,
            &[],
            false,
            12,
            DEFAULT_MAX_STEPS,
        )
        .expect("win64 zir runs");
        for (k, (c_res, z_res)) in win64_c_runs.iter().zip(win64_zir.iter()).enumerate() {
            match (c_res, z_res) {
                (Some(VecRun::Ok { ret: cr, .. }), Some(VecRun::Ok { ret: zr, .. })) => {
                    assert_eq!(cr, zr, "win64 mixed fp mismatch at k={k}");
                }
                other => panic!("unexpected win64 run outcome at k={k}: {other:?}"),
            }
        }

        // 2a. Synthetic ARM64 8-arg integer sum (tests x6/x7 expansion)
        // add x0, x0, x1; add x0, x0, x2; add x0, x0, x3; add x0, x0, x4;
        // add x0, x0, x5; add x0, x0, x6; add x0, x0, x7; ret
        let arm64_8arg_words: [u32; 8] = [
            0x8B01_0000,
            0x8B02_0000,
            0x8B03_0000,
            0x8B04_0000,
            0x8B05_0000,
            0x8B06_0000,
            0x8B07_0000,
            0xD65F_03C0,
        ];
        // 2b. Synthetic ARM64 scalar double FP: fadd d0, d0, d1; ret
        let arm64_fp_words: [u32; 2] = [0x1E61_2800, 0xD65F_03C0];
        let mut arm64_bytes = Vec::new();
        for w in arm64_8arg_words {
            arm64_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let arm64_fp_va = 0x40_0000u64 + arm64_bytes.len() as u64;
        for w in arm64_fp_words {
            arm64_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut arm64_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
        arm64_layout.slice = 0..arm64_bytes.len();
        arm64_layout.entry = Some(0x40_0000);
        arm64_layout.function_starts.push(arm64_fp_va);
        arm64_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x40_0000,
            size: arm64_bytes.len() as u64,
            offset: 0,
            file_size: arm64_bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let arm64_analysis =
            Analysis::with_layout(Arc::from(arm64_bytes), arm64_layout, &mut |_| {});
        let a8_sig = parse_c_signature(
            "uint64_t sum8(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return 0; }",
        )
        .unwrap();
        assert_eq!(a8_sig.params.len(), 8);
        assert!(!a8_sig.has_float);
        let a8_c = "uint64_t sum8(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return a+b+c+d+e+f+g+h; }";
        let a8_prep = PreparedCand {
            cand_src: format!("{C_CAND_PREAMBLE}\n{a8_c}\n"),
            entry_sym: "sum8".into(),
            ..PreparedCand::default()
        };
        let a8_c_runs = compile_and_run_c(&a8_prep, &a8_sig, &empty_graph, 12, None, t_out, None)
            .expect("arm64 8arg c");
        let (a8_zir, _, _) = run_zir_oracle(
            &arm64_analysis,
            0x40_0000,
            &a8_sig,
            &empty_graph,
            &[],
            false,
            12,
            DEFAULT_MAX_STEPS,
        )
        .expect("arm64 8arg zir");
        for (k, (c_res, z_res)) in a8_c_runs.iter().zip(a8_zir.iter()).enumerate() {
            match (c_res, z_res) {
                (Some(VecRun::Ok { ret: cr, .. }), Some(VecRun::Ok { ret: zr, .. })) => {
                    assert_eq!(cr, zr, "arm64 8arg mismatch at k={k}");
                }
                other => panic!("unexpected arm64 8arg outcome at k={k}: {other:?}"),
            }
        }

        let afp_sig =
            parse_c_signature("double addd(double a, double b) { return a + b; }").unwrap();
        assert!(afp_sig.has_float);
        assert_eq!(afp_sig.ret_kind, ReturnKind::Float64);
        let afp_c = "double addd(double a, double b) { return a + b; }";
        let afp_prep = PreparedCand {
            cand_src: format!("{C_CAND_PREAMBLE}\n{afp_c}\n"),
            entry_sym: "addd".into(),
            ..PreparedCand::default()
        };
        let afp_c_runs =
            compile_and_run_c(&afp_prep, &afp_sig, &empty_graph, 12, None, t_out, None)
                .expect("arm64 fp c");
        let (afp_zir, _, _) = run_zir_oracle(
            &arm64_analysis,
            arm64_fp_va,
            &afp_sig,
            &empty_graph,
            &[],
            false,
            12,
            DEFAULT_MAX_STEPS,
        )
        .expect("arm64 fp zir");
        for (k, (c_res, z_res)) in afp_c_runs.iter().zip(afp_zir.iter()).enumerate() {
            match (c_res, z_res) {
                (Some(VecRun::Ok { ret: cr, .. }), Some(VecRun::Ok { ret: zr, .. })) => {
                    assert_eq!(cr, zr, "arm64 fp mismatch at k={k}");
                }
                other => panic!("unexpected arm64 fp outcome at k={k}: {other:?}"),
            }
        }

        // 3. Pointer-to-float/double must be Ptr (NOT Float32/Float64) and SysV x86_64 scalar float must match.
        let ptr_float_sig =
            parse_c_signature("double read_d(const double *p) { return *p; }").unwrap();
        assert_eq!(ptr_float_sig.param_kinds, vec![ParamKind::Ptr]);
        assert!(ptr_float_sig.param_is_ptr[0]);
        assert_eq!(ptr_float_sig.ret_kind, ReturnKind::Float64);
        assert!(ptr_float_sig.has_float);

        let ptr_only_sig = parse_c_signature("void zero_f(float *out) { *out = 0.0f; }").unwrap();
        assert_eq!(ptr_only_sig.param_kinds, vec![ParamKind::Ptr]);
        assert!(!ptr_only_sig.has_float);

        // SysV x86_64: addsd xmm0, xmm1; ret (F2 0F 58 C1 C3)
        let sysv_fp: Vec<u8> = vec![0xF2, 0x0F, 0x58, 0xC1, 0xC3];
        let mut sysv_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        sysv_layout.slice = 0..sysv_fp.len();
        sysv_layout.entry = Some(0x40_1000);
        sysv_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x40_1000,
            size: sysv_fp.len() as u64,
            offset: 0,
            file_size: sysv_fp.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let sysv_analysis = Analysis::with_layout(Arc::from(sysv_fp), sysv_layout, &mut |_| {});
        let sfp_c = compile_and_run_c(&afp_prep, &afp_sig, &empty_graph, 12, None, t_out, None)
            .expect("sysv fp c");
        let (sfp_zir, _, _) = run_zir_oracle(
            &sysv_analysis,
            0x40_1000,
            &afp_sig,
            &empty_graph,
            &[],
            false,
            12,
            DEFAULT_MAX_STEPS,
        )
        .expect("sysv fp zir");
        for (k, (c_res, z_res)) in sfp_c.iter().zip(sfp_zir.iter()).enumerate() {
            match (c_res, z_res) {
                (Some(VecRun::Ok { ret: cr, .. }), Some(VecRun::Ok { ret: zr, .. })) => {
                    assert_eq!(cr, zr, "sysv fp mismatch at k={k}");
                }
                other => panic!("unexpected sysv fp outcome at k={k}: {other:?}"),
            }
        }
    }

    #[cfg(unix)]
    fn compile_test_so(
        c_code: &str,
        extra_flags: &[&str],
    ) -> (tempfile::TempDir, PathBuf, Analysis) {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("mod.c");
        let so_path = dir.path().join("mod.so");
        std::fs::write(&src_path, c_code).expect("write mod.c");
        let mut cmd = Command::new("cc");
        cmd.args(["-O1", "-shared", "-fPIC", "-fno-stack-protector"]);
        cmd.args(extra_flags);
        cmd.args([src_path.to_str().unwrap(), "-o", so_path.to_str().unwrap()]);
        let st = cmd.status().expect("compile mod.so");
        assert!(st.success(), "cc failed for test .so");
        let raw = std::fs::read(&so_path).expect("read mod.so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze mod.so");
        (dir, so_path, analysis)
    }

    #[cfg(unix)]
    #[test]
    fn certify_bc5_pointer_graph_2level_and_null_guard() {
        let (_dir, so_path, analysis) = compile_test_so(
            r#"#include <stdint.h>
struct Inner { uint64_t val; uint64_t pad; };
struct Outer { uint64_t tag; struct Inner *inner; };
uint64_t deref2(struct Outer *o) {
    if (!o) return 7;
    if (!o->inner) return 9;
    return o->tag + o->inner->val * 3ULL;
}
"#,
            &[],
        );
        let rep = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "deref2",
            8,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Zir,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify deref2");
        assert_eq!(
            rep.agrees, 0,
            "ZIR-only must not count as agrees: {:?}",
            rep.functions
        );
        assert_eq!(rep.tentative_zir_agrees, 1, "{:?}", rep.functions);
        assert_eq!(rep.functions[0].grade, CertifyGrade::TentativeZirAgrees);
        assert_eq!(rep.functions[0].agreed_vectors, 8);
    }

    #[cfg(unix)]
    #[test]
    fn certify_bc5_libc_stubs_memcpy_memcmp_strlen_memset() {
        let (_dir, so_path, analysis) = compile_test_so(
            r#"#include <stdint.h>
#include <stddef.h>
size_t strlen(const char *s);
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
uint64_t str_mix(char *dst, const char *src) {
    if (!dst || !src) return 0;
    size_t n = strlen(src);
    if (n > 16) n = 16;
    memcpy(dst, src, n);
    memset(dst + n, 'Z', 4);
    int eq = memcmp(dst, src, n);
    return (uint64_t)(n * 2u + (eq == 0 ? 1u : 0u));
}
"#,
            &["-fno-builtin"],
        );
        let rep = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "str_mix",
            8,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Zir,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify str_mix");
        assert_eq!(
            rep.agrees, 0,
            "ZIR-only must not count as agrees: {:?}",
            rep.functions
        );
        assert_eq!(rep.tentative_zir_agrees, 1, "{:?}", rep.functions);
        assert_eq!(rep.functions[0].grade, CertifyGrade::TentativeZirAgrees);
        assert_eq!(rep.functions[0].agreed_vectors, 8);
    }

    #[cfg(unix)]
    #[test]
    fn certify_bc5_native_oracle_wide_arity_and_fp() {
        let (_dir, so_path, analysis) = compile_test_so(
            r#"#include <stdint.h>
uint64_t sum8_native(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                     uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    return a + b * 2ULL + c * 3ULL + d * 4ULL + e * 5ULL + f * 6ULL + g * 7ULL + h * 8ULL;
}
double math_fp_native(double x, double y, double z) {
    return (x + y) * z - 1.25;
}
float math_f32_native(float x, float y) {
    return x * 2.0f + y;
}
"#,
            &[],
        );
        for name in ["sum8_native", "math_fp_native", "math_f32_native"] {
            let rep = certify_analysis(
                &analysis,
                Some(&so_path),
                None,
                name,
                8,
                DEFAULT_MAX_STEPS,
                1,
                true,
                OracleMode::Native,
                None,
                DEFAULT_TIMEOUT_MS,
            )
            .expect("certify native");
            assert_eq!(rep.agrees, 1, "{name}: {:?}", rep.functions);
            assert!(!rep.functions[0].self_referential_oracle, "{name}");
            assert_eq!(rep.functions[0].agreed_vectors, 8, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn certify_bc5_bounded_all_and_timeout() {
        let (_dir, so_path, analysis) = compile_test_so(
            r#"#include <stdint.h>
uint64_t fn_a(uint64_t x) { return (x ^ 0x55AAULL) * 3ULL + 11ULL; }
uint64_t fn_b(uint64_t x, uint64_t y) { return (x + y * 5ULL) ^ 0x1234ULL; }
"#,
            &[],
        );
        let rep = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "all",
            4,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Zir,
            Some(1),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("bounded all");
        assert_eq!(rep.total, 1);
        assert!(rep.budget_reached);
        assert!(rep.truncated_from_total.is_some());

        let tdir = tempfile::tempdir().expect("tempdir");
        let started = Instant::now();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 5"]);
        let err = run_command_with_timeout(
            &mut cmd,
            tdir.path(),
            "sleep_test",
            Duration::from_millis(200),
        )
        .err()
        .expect("sleep must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn certify_pie_elf_clears_df1_pie_only_for_64le_and_32be() {
        // 64-bit LE ET_DYN with PT_INTERP + PT_DYNAMIC(DT_FLAGS_1 = DF_1_PIE | DF_1_NOW)
        let mut elf64 = vec![0u8; 256];
        elf64[0..4].copy_from_slice(b"\x7fELF");
        elf64[4] = 2; // 64-bit
        elf64[5] = 1; // LE
        elf64[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf64[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf64[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf64[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        // phdr[0]: PT_INTERP
        elf64[64..68].copy_from_slice(&3u32.to_le_bytes());
        // phdr[1]: PT_DYNAMIC at offset 192, size 32
        elf64[120..124].copy_from_slice(&2u32.to_le_bytes());
        elf64[128..136].copy_from_slice(&192u64.to_le_bytes());
        elf64[152..160].copy_from_slice(&32u64.to_le_bytes());
        // dyn[0]: DT_FLAGS_1 = DF_1_PIE | DF_1_NOW (0x0800_0001)
        elf64[192..200].copy_from_slice(&DT_FLAGS_1.to_le_bytes());
        elf64[200..208].copy_from_slice(&0x0800_0001u64.to_le_bytes());

        let orig64 = elf64.clone();
        assert_eq!(
            classify_et_dyn_elf(&elf64),
            Ok(ElfDynKind::Pie { has_df1_pie: true })
        );
        let patched64 = clear_elf_df1_pie(&elf64).expect("patch elf64");
        assert_eq!(elf64, orig64, "input buffer must stay untouched");
        assert_eq!(
            u64::from_le_bytes(patched64[200..208].try_into().unwrap()),
            0x1
        );
        assert_eq!(
            classify_et_dyn_elf(&patched64),
            Ok(ElfDynKind::Pie { has_df1_pie: false })
        );

        // 32-bit BE ET_DYN with PT_INTERP + PT_DYNAMIC(DT_FLAGS_1 = DF_1_PIE | DF_1_NOW)
        let mut elf32 = vec![0u8; 160];
        elf32[0..4].copy_from_slice(b"\x7fELF");
        elf32[4] = 1; // 32-bit
        elf32[5] = 2; // BE
        elf32[16..18].copy_from_slice(&3u16.to_be_bytes()); // ET_DYN
        elf32[28..32].copy_from_slice(&52u32.to_be_bytes()); // e_phoff
        elf32[42..44].copy_from_slice(&32u16.to_be_bytes()); // e_phentsize
        elf32[44..46].copy_from_slice(&2u16.to_be_bytes()); // e_phnum
        // phdr[0]: PT_INTERP
        elf32[52..56].copy_from_slice(&3u32.to_be_bytes());
        // phdr[1]: PT_DYNAMIC at offset 128, size 16
        elf32[84..88].copy_from_slice(&2u32.to_be_bytes());
        elf32[88..92].copy_from_slice(&128u32.to_be_bytes());
        elf32[100..104].copy_from_slice(&16u32.to_be_bytes());
        // dyn[0]: DT_FLAGS_1 = DF_1_PIE | DF_1_NOW
        elf32[128..132].copy_from_slice(&(DT_FLAGS_1 as u32).to_be_bytes());
        elf32[132..136].copy_from_slice(&0x0800_0001u32.to_be_bytes());

        assert_eq!(
            classify_et_dyn_elf(&elf32),
            Ok(ElfDynKind::Pie { has_df1_pie: true })
        );
        let patched32 = clear_elf_df1_pie(&elf32).expect("patch elf32");
        assert_eq!(
            u32::from_be_bytes(patched32[132..136].try_into().unwrap()),
            0x1
        );
        assert_eq!(
            classify_et_dyn_elf(&patched32),
            Ok(ElfDynKind::Pie { has_df1_pie: false })
        );

        // Truncated/malformed buffers fail safely without panicking.
        assert!(classify_et_dyn_elf(&[]).is_err());
        assert!(classify_et_dyn_elf(b"\x7fELF\x02\x01").is_err());
        assert!(clear_elf_df1_pie(b"not-an-elf").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn certify_bd5_native_oracle_on_pie_executable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("pie_app.c");
        let pie_path = dir.path().join("pie_app");
        let c_code = r#"#include <stdint.h>
__attribute__((noinline))
uint64_t pie_mix(uint64_t a, uint64_t b) {
    return (a * 7ULL + b) ^ 0x1357ULL;
}
int main(void) {
    return (int)(pie_mix(1, 2) == 0);
}
"#;
        std::fs::write(&src_path, c_code).expect("write pie_app.c");
        let st = Command::new("cc")
            .args([
                "-O1",
                "-fPIE",
                "-pie",
                "-fno-stack-protector",
                src_path.to_str().unwrap(),
                "-o",
                pie_path.to_str().unwrap(),
            ])
            .status()
            .expect("compile pie_app");
        assert!(st.success(), "cc failed for PIE executable");
        let raw = std::fs::read(&pie_path).expect("read pie_app");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze pie_app");
        let rep = certify_analysis(
            &analysis,
            Some(&pie_path),
            None,
            "pie_mix",
            8,
            DEFAULT_MAX_STEPS,
            1,
            true,
            OracleMode::Native,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify pie_mix");
        assert_eq!(rep.agrees, 1, "{:?}", rep.functions);
        assert!(!rep.functions[0].self_referential_oracle);
        assert_eq!(rep.functions[0].agreed_vectors, 8);
        assert!(
            rep.oracles_available
                .iter()
                .any(|o| o.starts_with("native_")),
            "expected native oracle, got {:?}",
            rep.oracles_available
        );
    }

    #[test]
    fn certify_be5_destructor_null_seeding_and_rhs_ptr_arith() {
        // 1. Destructor/free call `EVP_PKEY_free(arg0[2])` seeds NULL at offset 16.
        let free_c = "void cleanup_fn(uint64_t *arg0) {\n    EVP_PKEY_free(arg0[2]);\n    arg0[2] = 0;\n    return;\n}\n";
        let free_sig = parse_c_signature(free_c).expect("parse cleanup sig");
        let free_graph = extract_pointer_graph(free_c, &free_sig, None, 8);
        assert!(
            free_graph
                .edges
                .iter()
                .any(|e| e.parent_slot == 0 && e.offset == 16 && e.child_slot == 32),
            "expected NULL edge at slot 0 offset 16, got {:?}",
            free_graph.edges
        );

        // 2. RHS pointer arithmetic cast `*(uint64_t *)(((uint64_t)(arg1) << 5) + arg0->field_20)` wires slot 0 offset 0x20.
        let rhs_c = "struct auto_s_db_0 { uint8_t pad_0[32]; uint64_t field_20; int32_t field_28; };\nuint64_t db_name(const struct auto_s_db_0 *arg0, int32_t arg1) {\n    if ((arg1 >= 0) && (arg0->field_28 > arg1)) return *(uint64_t *)(((uint64_t)(arg1) << 5) + arg0->field_20);\n    return 0;\n}\n";
        let rhs_sig = parse_c_signature(rhs_c).expect("parse db_name sig");
        let rhs_graph = extract_pointer_graph(rhs_c, &rhs_sig, None, 8);
        assert!(
            rhs_graph
                .edges
                .iter()
                .any(|e| e.parent_slot == 0 && e.offset == 0x20 && e.child_slot != 32),
            "expected valid child edge at slot 0 offset 0x20, got {:?}",
            rhs_graph.edges
        );

        // 3. Unreferenced callee-only uint64_t field_8 is zeroed, while referenced field_10 is not.
        let cal_c = "struct auto_s_p_0 { uint8_t *field_0; uint64_t field_8, field_10; };\nuint64_t subsel_err(struct auto_s_p_0 *arg0) {\n    if (arg0->field_10 == 0) return 0;\n    return arg0->field_10;\n}\n";
        let cal_sig = parse_c_signature(cal_c).expect("parse subsel_err sig");
        let cal_graph = extract_pointer_graph(cal_c, &cal_sig, None, 8);
        assert!(
            cal_graph
                .edges
                .iter()
                .any(|e| e.parent_slot == 0 && e.offset == 0x8 && e.child_slot == 32),
            "expected NULL edge for unreferenced field_8, got {:?}",
            cal_graph.edges
        );
        assert!(
            !cal_graph
                .edges
                .iter()
                .any(|e| e.parent_slot == 0 && e.offset == 0x10 && e.child_slot == 32),
            "referenced field_10 must not be forced NULL, got {:?}",
            cal_graph.edges
        );
        let child_slot_0 = cal_graph
            .edges
            .iter()
            .find(|e| e.parent_slot == 0 && e.offset == 0 && e.child_slot < 32)
            .map(|e| e.child_slot)
            .expect("expected allocated child slot for field_0");
        assert!(
            cal_graph
                .edges
                .iter()
                .any(|e| e.parent_slot == child_slot_0 && e.child_slot == 33),
            "expected zero-init edge (child_slot == 33) for unreferenced child slot {child_slot_0}, got {:?}",
            cal_graph.edges
        );
    }

    #[test]
    fn certify_hoz_norm_ptr_normalizes_callee_stack_pointers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let c_path = dir.path().join("norm_ptr.c");
        let bin_path = dir.path().join("norm_ptr");
        let src = format!(
            "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n{C_VECTOR_SEED_HELPERS}\n\
            int main(void) {{\n\
                uint64_t ab1 = 0x7fff12340000ULL, ab2 = 0x7ffeabcd0000ULL;\n\
                uint64_t bb = 0x555500100000ULL;\n\
                uint64_t s1 = hoz_norm_ptr(ab1 - 0x400ULL, ab1, bb);\n\
                uint64_t s2 = hoz_norm_ptr(ab2 - 0x400ULL, ab2, bb);\n\
                if (s1 != 0x57AC000000000000ULL || s2 != s1) return 1;\n\
                if (hoz_norm_ptr(ab1 + 0x28ULL, ab1, bb) != (0xCAFE000000000000ULL | 0x28ULL)) return 2;\n\
                if (hoz_norm_ptr(bb + 0x80ULL, ab1, bb) != (0xBEEF000000000000ULL | 0x80ULL)) return 3;\n\
                if (hoz_norm_ptr(0x1234ULL, ab1, bb) != 0x1234ULL) return 4;\n\
                return 0;\n\
            }}\n"
        );
        std::fs::write(&c_path, src).expect("write norm_ptr.c");
        let status = Command::new("cc")
            .args([
                "-std=gnu11",
                "-O1",
                c_path.to_str().unwrap_or_default(),
                "-o",
                bin_path.to_str().unwrap_or_default(),
            ])
            .status()
            .expect("compile norm_ptr");
        assert!(status.success(), "cc failed for norm_ptr test");
        let run = Command::new(&bin_path).status().expect("run norm_ptr");
        assert!(run.success(), "norm_ptr assertions failed: {run}");
    }

    #[cfg(unix)]
    #[test]
    fn certify_bf1_tls_canary_page_and_non_empty_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("canary.c");
        let so_path = dir.path().join("canary.so");
        let c_code = r#"#include <stdint.h>
__attribute__((noinline))
uint64_t canary_hash(uint64_t x) {
    volatile uint8_t buf[32];
    for (int i = 0; i < 32; i++) buf[i] = (uint8_t)(x + (uint64_t)i);
    uint64_t acc = x;
    for (int i = 0; i < 32; i++) acc = (acc * 131ULL) ^ buf[i];
    return acc;
}
"#;
        std::fs::write(&src_path, c_code).expect("write canary.c");
        let st = Command::new("cc")
            .args([
                "-O2",
                "-shared",
                "-fPIC",
                "-fstack-protector-strong",
                src_path.to_str().unwrap(),
                "-o",
                so_path.to_str().unwrap(),
            ])
            .status()
            .expect("compile canary.so");
        assert!(st.success(), "cc failed for canary.so");
        let raw = std::fs::read(&so_path).expect("read canary.so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze canary.so");

        // ZIR mode: TLS scratch canary prevents immediate trap on fs:[0x28], and grade is TentativeZirAgrees.
        let zir_rep = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "canary_hash",
            8,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Zir,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify canary zir");
        assert_eq!(zir_rep.agrees, 0, "{:?}", zir_rep.functions);
        assert_eq!(zir_rep.tentative_zir_agrees, 1, "{:?}", zir_rep.functions);
        assert_eq!(zir_rep.functions[0].grade, CertifyGrade::TentativeZirAgrees);
        assert!(!zir_rep.functions[0].reason.is_empty());

        // Native mode: independent oracle agrees and reason is non-empty.
        let nat_rep = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "canary_hash",
            8,
            DEFAULT_MAX_STEPS,
            1,
            true,
            OracleMode::Native,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify canary native");
        assert_eq!(nat_rep.agrees, 1, "{:?}", nat_rep.functions);
        assert_eq!(nat_rep.tentative_zir_agrees, 0, "{:?}", nat_rep.functions);
        assert!(!nat_rep.functions[0].reason.is_empty());
        assert!(format_certify_text(&nat_rep).contains("tentative_zir_agrees=0"));
    }

    #[cfg(unix)]
    #[test]
    fn certify_bf2_catches_subword_compare_width_bug() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("subword.c");
        let so_path = dir.path().join("subword.so");
        let c_code = r#"#include <stdint.h>
__attribute__((noinline))
uint64_t check_low16(uint64_t x) {
    return ((uint16_t)x != 0x2Bu) ? 1ULL : 0ULL;
}
"#;
        std::fs::write(&src_path, c_code).expect("write subword.c");
        let st = Command::new("cc")
            .args([
                "-O2",
                "-shared",
                "-fPIC",
                src_path.to_str().unwrap(),
                "-o",
                so_path.to_str().unwrap(),
            ])
            .status()
            .expect("compile subword.so");
        assert!(st.success(), "cc failed for subword.so");
        let raw = std::fs::read(&so_path).expect("read subword.so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze subword.so");
        let fn_va = analysis
            .functions
            .iter()
            .find(|f| f.name == "check_low16")
            .expect("find check_low16")
            .start;

        // Native certify on unmodified HoZ output must agree (exact 16-bit compare semantics).
        let good = certify_analysis(
            &analysis,
            Some(&so_path),
            None,
            "check_low16",
            16,
            DEFAULT_MAX_STEPS,
            2,
            true,
            OracleMode::Native,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify good");
        assert_eq!(good.agrees, 1, "{:?}", good.functions);

        // Compile a native harness directly comparing `check_low16` (correct 16-bit) vs
        // a mutated 64-bit compare bug (`x != 0x2B`) on an input with non-zero upper bits.
        let mut_src = dir.path().join("mut_check.c");
        let mut_bin = dir.path().join("mut_check");
        std::fs::write(
            &mut_src,
            r#"#include <stdint.h>
#include <stdio.h>
#include <dlfcn.h>
typedef uint64_t (*fn_t)(uint64_t);
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) return 2;
    fn_t real_fn = (fn_t)dlsym(h, "check_low16");
    if (!real_fn) return 3;
    uint64_t x = 0x0100002BULL; /* high error source byte set, low 16 bits == 0x2B */
    uint64_t real_out = real_fn(x);
    uint64_t buggy_out = (x != 0x2BULL) ? 1ULL : 0ULL;
    printf("real=%llu buggy=%llu\n", (unsigned long long)real_out, (unsigned long long)buggy_out);
    return (real_out == 0 && buggy_out == 1) ? 0 : 1;
}
"#,
        )
        .expect("write mut_check.c");
        let cst = Command::new("cc")
            .args([
                "-O2",
                mut_src.to_str().unwrap(),
                "-ldl",
                "-o",
                mut_bin.to_str().unwrap(),
            ])
            .status()
            .expect("compile mut_check");
        assert!(cst.success());
        let rst = Command::new(&mut_bin)
            .arg(so_path.to_str().unwrap())
            .status()
            .expect("run mut_check");
        assert!(
            rst.success(),
            "native oracle must distinguish 16-bit compare from 64-bit compare bug (fn_va=0x{fn_va:x})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ext_data_noreturn_void_and_dblptr_cmp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("bg1_holdout.c");
        let so = dir.path().join("bg1_holdout.so");
        let c_code = r#"#include <stdint.h>
int ext_flag = 0;
void *ext_ptr = 0;
__attribute__((noreturn)) void die_fatal(const char *msg) {
    (void)msg;
    __builtin_trap();
}
void set_ext_globals(void *p) {
    ext_flag = 1;
    ext_ptr = p;
}
int dbl_ptr_ucmp(const uint32_t *const *a, const uint32_t *const *b) {
    uint32_t x = (*a)[2];
    uint32_t y = (*b)[2];
    if (y < x) return -1;
    return x != y;
}
void must_die_void(void) {
    die_fatal("boom");
}
"#;
        std::fs::write(&src, c_code).expect("write bg1_holdout.c");
        let status = Command::new("cc")
            .args([
                "-O2",
                "-shared",
                "-fPIC",
                "-fno-stack-protector",
                src.to_str().unwrap(),
                "-o",
                so.to_str().unwrap(),
            ])
            .status()
            .expect("compile bg1_holdout.so");
        assert!(status.success());

        let raw = std::fs::read(&so).expect("read .so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze");

        let find_va = |name: &str| {
            analysis
                .functions
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.start)
                .unwrap_or_else(|| panic!("missing {name}"))
        };

        // 1. set_ext_globals: must bind globals & agree with native oracle (not trivially_empty_void)
        let set_va = find_va("set_ext_globals");
        let set_rep = certify_analysis(
            &analysis,
            Some(&so),
            None,
            &format!("0x{set_va:X}"),
            8,
            DEFAULT_MAX_STEPS,
            1,
            true,
            OracleMode::Native,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify set_ext_globals");
        assert_eq!(set_rep.agrees, 1, "{:?}", set_rep.functions);
        assert!(!set_rep.self_referential_oracle);

        // 2. dbl_ptr_ucmp: double-pointer graph + unsigned 32-bit compare must agree on native oracle
        let cmp_va = find_va("dbl_ptr_ucmp");
        let cmp_rep = certify_analysis(
            &analysis,
            Some(&so),
            None,
            &format!("0x{cmp_va:X}"),
            12,
            DEFAULT_MAX_STEPS,
            1,
            true,
            OracleMode::Native,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify dbl_ptr_ucmp");
        assert_eq!(cmp_rep.agrees, 1, "{:?}", cmp_rep.functions);
        assert!(!cmp_rep.self_referential_oracle);

        // 3. must_die_void: noreturn function must emit void (no missing_return_in_non_void_body)
        let die_va = find_va("must_die_void");
        let dec = decompile_ssa_with_options(
            &analysis,
            die_va,
            None,
            None,
            None,
            None,
            DecompileOptions::default(),
        )
        .expect("decompile must_die_void");
        assert!(
            dec.signature.contains("void must_die_void(") || dec.signature.contains("void sub_"),
            "expected void noreturn signature:\n{}",
            dec.signature
        );
    }

    #[test]
    fn extract_pointer_graph_zeroes_unreferenced_named_u64_fields() {
        let c_body = r#"
struct auto_s_sub_DB910_0 { uint64_t __begin_, __end_, __cap_; uint32_t field_18; };
uint64_t sub_DB910(struct auto_s_sub_DB910_0 *arg0, uint8_t *arg1, uint64_t arg2) {
    if ((arg1 != 0) && (arg0->field_18 == 0) && (arg2 != 0)) {
        sub_DB580(arg0, arg1, arg2);
        return 0;
    }
    return 0;
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");
        let graph = extract_pointer_graph(c_body, &sig, None, 8);
        for off in [0u16, 8, 16] {
            assert!(
                graph
                    .edges
                    .iter()
                    .any(|e| e.parent_slot == 0 && e.offset == off && e.child_slot == 32),
                "expected NULL-zero edge for offset {off}, got: {:?}",
                graph.edges
            );
        }
        assert!(
            !graph
                .edges
                .iter()
                .any(|e| e.parent_slot == 0 && e.offset == 24 && e.child_slot == 32),
            "referenced field_18 must not be zeroed: {:?}",
            graph.edges
        );
    }

    fn test_leb_u32(mut v: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn test_leb_i32(mut v: i32, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
            out.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }

    fn test_wasm_sec(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        test_leb_u32(payload.len() as u32, &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn test_wasm_str(s: &str, out: &mut Vec<u8>) {
        test_leb_u32(s.len() as u32, out);
        out.extend_from_slice(s.as_bytes());
    }

    fn test_wasm_type(params: &[u8], results: &[u8], out: &mut Vec<u8>) {
        out.push(0x60);
        test_leb_u32(params.len() as u32, out);
        out.extend_from_slice(params);
        test_leb_u32(results.len() as u32, out);
        out.extend_from_slice(results);
    }

    fn test_wasm_body(locals: &[(u32, u8)], code: &[u8], out: &mut Vec<u8>) {
        let mut body = Vec::new();
        test_leb_u32(locals.len() as u32, &mut body);
        for &(cnt, vt) in locals {
            test_leb_u32(cnt, &mut body);
            body.push(vt);
        }
        body.extend_from_slice(code);
        body.push(0x0B);
        test_leb_u32(body.len() as u32, out);
        out.extend_from_slice(&body);
    }

    fn build_bg4_certify_wasm() -> Vec<u8> {
        const I32: u8 = 0x7F;
        const F64: u8 = 0x7C;
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        let mut types = Vec::new();
        test_leb_u32(4, &mut types);
        test_wasm_type(&[I32, I32, I32], &[I32], &mut types); // 0: eqz_guard
        test_wasm_type(&[I32, I32], &[I32], &mut types); // 1: switch_table
        test_wasm_type(&[F64, F64, I32], &[I32], &mut types); // 2: f64_select_arith
        test_wasm_type(&[I32], &[I32], &mut types); // 3: mem_bump
        wasm.extend(test_wasm_sec(1, &types));

        let mut funcs = Vec::new();
        test_leb_u32(4, &mut funcs);
        funcs.extend([0, 1, 2, 3]);
        wasm.extend(test_wasm_sec(3, &funcs));

        let mut mem = Vec::new();
        test_leb_u32(1, &mut mem);
        mem.push(0x00);
        test_leb_u32(1, &mut mem);
        wasm.extend(test_wasm_sec(5, &mem));

        let mut exports = Vec::new();
        test_leb_u32(5, &mut exports);
        test_wasm_str("memory", &mut exports);
        exports.push(0x02);
        test_leb_u32(0, &mut exports);
        for (i, nm) in ["eqz_guard", "switch_table", "f64_select_arith", "mem_bump"]
            .iter()
            .enumerate()
        {
            test_wasm_str(nm, &mut exports);
            exports.push(0x00);
            test_leb_u32(i as u32, &mut exports);
        }
        wasm.extend(test_wasm_sec(7, &exports));

        let mut code_sec = Vec::new();
        test_leb_u32(4, &mut code_sec);

        // 0: eqz_guard(ptr, len, limit) -> i32
        let mut c0 = Vec::new();
        c0.extend([0x20, 0x01, 0x45, 0x04, 0x40, 0x41]);
        test_leb_i32(-1, &mut c0);
        c0.extend([0x0F, 0x0B]);
        c0.extend([0x20, 0x00, 0x45, 0x04, 0x40, 0x00, 0x0B]);
        c0.extend([0x20, 0x02, 0x45, 0x04, 0x40, 0x20, 0x01, 0x0F, 0x0B]);
        c0.extend([0x20, 0x01, 0x20, 0x02, 0x20, 0x01, 0x20, 0x02, 0x48, 0x1B]);
        test_wasm_body(&[], &c0, &mut code_sec);

        // 1: switch_table(op, x) -> i32
        let mut c1 = Vec::new();
        for _ in 0..5 {
            c1.extend([0x02, 0x40]);
        }
        c1.extend([0x20, 0x00, 0x0E]);
        test_leb_u32(4, &mut c1);
        for d in 0u32..4 {
            test_leb_u32(d, &mut c1);
        }
        test_leb_u32(4, &mut c1);
        c1.extend([0x0B, 0x20, 0x01, 0x41]);
        test_leb_i32(11, &mut c1);
        c1.extend([0x6A, 0x0F]);
        c1.extend([0x0B, 0x20, 0x01, 0x41]);
        test_leb_i32(3, &mut c1);
        c1.extend([0x6C, 0x0F]);
        c1.extend([0x0B, 0x20, 0x01, 0x41]);
        test_leb_i32(7, &mut c1);
        c1.extend([0x73, 0x0F]);
        c1.extend([0x0B, 0x20, 0x01, 0x41]);
        test_leb_i32(5, &mut c1);
        c1.extend([0x6B, 0x0F]);
        c1.extend([0x0B, 0x41]);
        test_leb_i32(-99, &mut c1);
        test_wasm_body(&[], &c1, &mut code_sec);

        // 2: f64_select_arith(x, y, flag) -> i32
        let mut c2 = Vec::new();
        c2.extend([0x20, 0x00, 0x20, 0x01, 0xA1, 0x21, 0x03]); // l3 = x - y
        c2.push(0x44);
        c2.extend_from_slice(&1.0_f64.to_le_bytes());
        c2.extend([0x20, 0x03, 0x20, 0x02, 0x1B]); // (flag != 0) ? 1.0 : l3
        c2.push(0x44);
        c2.extend_from_slice(&(-8.0_f64).to_le_bytes());
        c2.push(0xA1); // - (-8.0)
        c2.extend([0xFC, 0x03]); // i32.trunc_sat_f64_u
        test_wasm_body(&[(1, F64)], &c2, &mut code_sec);

        // 3: mem_bump(delta) -> i32
        // mem[0x400] += delta; return mem[0x400] ^ 0x5A;
        let mut c3 = Vec::new();
        c3.extend([0x41]);
        test_leb_i32(0x400, &mut c3);
        c3.extend([0x41]);
        test_leb_i32(0x400, &mut c3);
        c3.extend([0x28, 0x02, 0x00]); // i32.load 0
        c3.extend([0x20, 0x00, 0x6A]); // + delta
        c3.extend([0x36, 0x02, 0x00]); // i32.store 0
        c3.extend([0x41]);
        test_leb_i32(0x400, &mut c3);
        c3.extend([0x28, 0x02, 0x00]); // i32.load 0
        c3.extend([0x41]);
        test_leb_i32(0x5A, &mut c3);
        c3.push(0x73); // ^ 0x5A
        test_wasm_body(&[], &c3, &mut code_sec);

        wasm.extend(test_wasm_sec(10, &code_sec));

        // Data section seeding 0x400 with little-endian 0x00000011 (17)
        let mut data_sec = Vec::new();
        test_leb_u32(1, &mut data_sec);
        data_sec.push(0x00); // active, mem 0
        data_sec.push(0x41);
        test_leb_i32(0x400, &mut data_sec);
        data_sec.push(0x0B);
        test_leb_u32(4, &mut data_sec);
        data_sec.extend_from_slice(&17u32.to_le_bytes());
        wasm.extend(test_wasm_sec(11, &data_sec));

        wasm
    }

    #[test]
    fn certify_wasm_wasmi_oracle_agrees_and_catches_negative_control() {
        let wasm_bytes = build_bg4_certify_wasm();
        let dir = tempfile::tempdir().expect("tempdir");
        let wasm_path = dir.path().join("bg4_cert.wasm");
        std::fs::write(&wasm_path, &wasm_bytes).expect("write wasm");

        let analysis =
            Analysis::analyze(Arc::from(wasm_bytes.as_slice()), None, None).expect("analyze wasm");
        // Safe by default (unsafe_host_exec = false): wasmi runs independently!
        let report = certify_analysis(
            &analysis,
            Some(&wasm_path),
            None,
            "all",
            16,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Auto,
            Some(10),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify wasm all");

        assert!(
            report.oracles_available.iter().any(|o| o == "wasmi"),
            "expected wasmi in oracles_available: {:?}",
            report.oracles_available
        );
        assert!(!report.self_referential_oracle, "report: {report:?}");
        assert_eq!(report.differs, 0, "functions: {:?}", report.functions);
        assert_eq!(
            report.compile_failed, 0,
            "functions: {:?}",
            report.functions
        );
        assert!(
            report.agrees >= 4,
            "expected all 4 functions to agree via wasmi, got: {:?}",
            report.functions
        );
        for f in &report.functions {
            assert_eq!(f.grade, CertifyGrade::Agrees, "{f:?}");
            assert!(!f.self_referential_oracle, "{f:?}");
            assert_eq!(f.oracles_used, vec!["wasmi".to_owned()], "{f:?}");
        }

        // Negative controls: invert branch in eqz_guard & perturb constant in switch_table.
        let oracle = WasmCertifyOracle::from_bytes(&wasm_bytes).expect("oracle");
        let wasm_info = analysis.layout.wasm.as_deref().expect("wasm layout");

        let eqz_va = wasm_info.functions[0].va;
        let eqz_code = decompile_ssa_with_options(
            &analysis,
            eqz_va,
            None,
            None,
            None,
            None,
            DecompileOptions::default(),
        )
        .expect("decompile eqz_guard")
        .pseudocode
        .text("eqz_guard");
        assert!(eqz_code.contains("== 0"), "eqz_code:\n{eqz_code}");
        let eqz_bad = eqz_code.replacen("== 0", "!= 0", 1);
        let eqz_res = certify_wasm_c_body(
            Some(&analysis),
            None,
            &oracle,
            wasm_info,
            format!("0x{eqz_va:X}"),
            "eqz_guard".into(),
            "eqz_guard",
            &[
                WasmOracleValKind::I32,
                WasmOracleValKind::I32,
                WasmOracleValKind::I32,
            ],
            &[WasmOracleValKind::I32],
            &eqz_bad,
            None,
            16,
            1,
            &[eqz_va],
            false,
            Vec::new(),
            Duration::from_secs(5),
            Instant::now(),
        );
        assert_eq!(
            eqz_res.grade,
            CertifyGrade::Differs,
            "negative control failed (eqz_guard): {eqz_res:?}"
        );
        assert!(!eqz_res.self_referential_oracle);
        assert!(eqz_res.mismatch.is_some());

        let sw_va = wasm_info.functions[1].va;
        let sw_code = decompile_ssa_with_options(
            &analysis,
            sw_va,
            None,
            None,
            None,
            None,
            DecompileOptions::default(),
        )
        .expect("decompile switch_table")
        .pseudocode
        .text("switch_table");
        assert!(sw_code.contains("0xB"), "sw_code:\n{sw_code}");
        let sw_bad = sw_code.replacen("0xB", "0xC", 1);
        let sw_res = certify_wasm_c_body(
            Some(&analysis),
            None,
            &oracle,
            wasm_info,
            format!("0x{sw_va:X}"),
            "switch_table".into(),
            "switch_table",
            &[WasmOracleValKind::I32, WasmOracleValKind::I32],
            &[WasmOracleValKind::I32],
            &sw_bad,
            None,
            16,
            1,
            &[sw_va],
            false,
            Vec::new(),
            Duration::from_secs(5),
            Instant::now(),
        );
        assert_eq!(
            sw_res.grade,
            CertifyGrade::Differs,
            "negative control failed (switch_table): {sw_res:?}"
        );
        assert!(!sw_res.self_referential_oracle);
        assert!(sw_res.mismatch.is_some());
    }

    #[test]
    fn certify_wasm_import_dependent_is_unchecked_requires_host_imports() {
        const I32: u8 = 0x7F;
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        let mut types = Vec::new();
        test_leb_u32(1, &mut types);
        test_wasm_type(&[I32], &[I32], &mut types);
        wasm.extend(test_wasm_sec(1, &types));

        let mut imports = Vec::new();
        test_leb_u32(1, &mut imports);
        test_wasm_str("env", &mut imports);
        test_wasm_str("host_fn", &mut imports);
        imports.push(0x00); // func
        test_leb_u32(0, &mut imports);
        wasm.extend(test_wasm_sec(2, &imports));

        let mut funcs = Vec::new();
        test_leb_u32(1, &mut funcs);
        funcs.push(0);
        wasm.extend(test_wasm_sec(3, &funcs));

        let mut exports = Vec::new();
        test_leb_u32(1, &mut exports);
        test_wasm_str("call_host", &mut exports);
        exports.push(0x00);
        test_leb_u32(1, &mut exports); // func 0 is import, func 1 is defined
        wasm.extend(test_wasm_sec(7, &exports));

        let mut code_sec = Vec::new();
        test_leb_u32(1, &mut code_sec);
        test_wasm_body(&[], &[0x20, 0x00, 0x10, 0x00], &mut code_sec);
        wasm.extend(test_wasm_sec(10, &code_sec));

        let analysis =
            Analysis::analyze(Arc::from(wasm.as_slice()), None, None).expect("analyze import wasm");
        let report = certify_analysis(
            &analysis,
            None,
            None,
            "all",
            8,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Auto,
            Some(5),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify import wasm");
        assert_eq!(report.agrees, 0);
        assert_eq!(report.unchecked, 1);
        assert!(report.self_referential_oracle);
        assert!(
            report.functions[0]
                .blind_spots
                .iter()
                .any(|b| b == "requires_host_imports"),
            "expected requires_host_imports blind spot: {:?}",
            report.functions[0].blind_spots
        );
    }

    #[test]
    fn prepare_cand_c_noreturn_value_expr_and_typed_rodata_array() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        // Place a 4-element uint32_t table [1, 2, 3, 4] at VA 0xF2980
        let mut payload = vec![0u8; 32];
        for (i, v) in [1u32, 2, 3, 4].iter().enumerate() {
            payload[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        layout.sections.push(zeus_core::arch::Section {
            group: "ELF".into(),
            name: ".rodata".into(),
            address: 0xF2980,
            size: 32,
            offset: 0,
            file_size: 32,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(payload.as_slice()), layout, &mut |_| {});
        let c_body = r#"#include <stdint.h>
uint64_t f(void) {
    #define g_F2980 (*(const uint32_t (*)[16])0xF2980ULL) /* rodata */
    __attribute__((weak)) extern uintptr_t log_fatal ( );
    __attribute__((weak)) extern void *nr_ptr ( );
    #define log_fatal(...) ((log_fatal) ? (log_fatal)(__VA_ARGS__) : 0)
    #define nr_ptr(...) ((nr_ptr) ? (nr_ptr)(__VA_ARGS__) : 0)
    void *p = nr_ptr("boom");
    uintptr_t x = log_fatal("bye");
    return (uintptr_t)p + x + g_F2980[2];
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");
        let prep = prepare_cand_c(&analysis, c_body, &sig, false);
        assert!(
            prep.cand_src
                .contains("static const uint32_t g_F2980[16] = {"),
            "expected typed uint32_t array in:\n{}",
            prep.cand_src
        );
        assert!(
            prep.cand_src.contains("(uint32_t)0x3ULL"),
            "expected decoded element 3 in:\n{}",
            prep.cand_src
        );
        assert!(
            prep.cand_src
                .contains("#define log_fatal(...) (abort(), (uintptr_t)0)"),
            "expected value-safe noreturn macro for log_fatal in:\n{}",
            prep.cand_src
        );
        // Also ensure noreturn_macro_rhs handles all primitive return types
        assert_eq!(noreturn_macro_rhs("void"), "abort()");
        assert_eq!(noreturn_macro_rhs("void *"), "(abort(), (void *)0)");
        assert_eq!(noreturn_macro_rhs("float"), "(abort(), 0.0f)");
        assert_eq!(noreturn_macro_rhs("double"), "(abort(), 0.0)");
    }

    #[test]
    fn certify_relro_binding_libc_alias_and_precond_seeding() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.sections.push(zeus_core::arch::Section {
            group: "ELF".into(),
            name: ".data.rel.ro".into(),
            address: 0xE0FC0,
            size: 64,
            offset: 0,
            file_size: 64,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(&vec![0u8; 64][..]), layout, &mut |_| {});

        // 1. Native mode binds `#define g_E0FC0` to live `.data.rel.ro` memory instead of raw zero bytes.
        let relro_c = r#"#include <stdint.h>
uint64_t sub_7C3B0(uint32_t arg0) {
    #define g_E0FC0 (*(const uint8_t (*)[64])0xE0FC0ULL) /* rodata */
    return *(const uint64_t *)(g_E0FC0 + arg0);
}
"#;
        let relro_sig = parse_c_signature(relro_c).expect("parse relro sig");
        let relro_prep = prepare_cand_c(&analysis, relro_c, &relro_sig, true);
        assert!(
            relro_prep
                .cand_src
                .contains("uint8_t *__hoz_g_g_E0FC0 = NULL;")
        );
        assert!(
            relro_prep
                .cand_src
                .contains("#define g_E0FC0 (*(const uint8_t (*)[64])__hoz_g_g_E0FC0)")
        );
        assert!(
            relro_prep
                .native_global_binds
                .iter()
                .any(|b| b.sym == "g_E0FC0" && b.va == 0xE0FC0 && !b.is_writable)
        );

        // 2. Libc-colliding target symbol (`mkdtemp`) is aliased in BOTH native and ZIR modes.
        let mk_c = r#"#include <stdint.h>
uint8_t *mkdtemp(uint8_t *arg0) {
    return arg0;
}
"#;
        let mk_sig = parse_c_signature(mk_c).expect("parse mkdtemp sig");
        assert!(is_c_header_fn_name("mkdtemp"));
        let mk_zir = prepare_cand_c(&analysis, mk_c, &mk_sig, false);
        assert_eq!(mk_zir.entry_sym, "hoz_cand_entry");
        assert!(mk_zir.cand_src.contains("uint8_t *hoz_cand_entry("));
        let mk_nat = prepare_cand_c(&analysis, mk_c, &mk_sig, true);
        assert_eq!(mk_nat.entry_sym, "hoz_cand_entry");

        // 3. Non-zero divisor and noreturn assert-guard precondition seeding.
        let div_c = r#"#include <stdint.h>
uint64_t mod_fn(uint8_t *arg0, uint64_t arg1) {
    return (uint64_t)(*arg0) % arg1;
}
"#;
        let div_sig = parse_c_signature(div_c).expect("parse div sig");
        let div_graph = extract_pointer_graph(div_c, &div_sig, None, 8);
        assert_eq!(div_graph.nonzero_scalar_mask, 1u32 << 1);

        let guard_c = r#"#include <stdint.h>
struct S { uint8_t pad_0[32]; uint8_t *field_20; int32_t field_28; };
uint64_t guard_fn(struct S *arg0, uint32_t arg1) {
    if (arg1 != 1) abort();
    int32_t v1 = arg0->field_28;
    if (v1 <= 0) abort();
    return (uint64_t)(arg1 + (uint32_t)v1);
}
"#;
        let guard_sig = parse_c_signature(guard_c).expect("parse guard sig");
        let guard_graph = extract_pointer_graph(guard_c, &guard_sig, None, 8);
        assert!(guard_graph.fixed_scalars.contains(&(1, 1)));
        assert!(guard_graph.pos_i32_fields.contains(&(0, 0x28)));
        assert!(guard_graph.precond_spec().contains("s:1=1"));
        assert!(guard_graph.precond_spec().contains("f:0:40=1"));
    }

    #[cfg(unix)]
    #[test]
    fn stack_anchor_normalizes_local_outparam_even_with_fixed_mmap_arena() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("stack_outparam.c");
        let so = dir.path().join("stack_outparam.so");
        let c_code = r#"#include <stdint.h>
__attribute__((noinline))
extern int ext_open(void **out, uint32_t algo);
int open_with_local(uint32_t algo) {
    void *handle = 0;
    int rc = ext_open(&handle, algo);
    if (rc != 0) return rc;
    return (handle != 0) ? 1 : 0;
}
"#;
        std::fs::write(&src, c_code).expect("write stack_outparam.c");
        let st = Command::new("cc")
            .args([
                "-O2",
                "-shared",
                "-fPIC",
                "-fno-stack-protector",
                src.to_str().unwrap(),
                "-o",
                so.to_str().unwrap(),
            ])
            .status()
            .expect("compile stack_outparam.so");
        assert!(st.success());
        let raw = std::fs::read(&so).expect("read .so");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze");
        let rep = certify_analysis(
            &analysis,
            Some(&so),
            None,
            "open_with_local",
            8,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Zir,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify open_with_local zir");
        assert_eq!(rep.differs, 0, "{:?}", rep.functions);
        assert_eq!(rep.compile_failed, 0, "{:?}", rep.functions);
        assert_eq!(rep.tentative_zir_agrees, 1, "{:?}", rep.functions);
    }

    #[test]
    fn large_memory_wasm_certify_with_sparse_data_div_traps_and_bb_coverage() {
        fn leb_u32(mut v: u32, out: &mut Vec<u8>) {
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn leb_i32(mut v: i32, out: &mut Vec<u8>) {
            loop {
                let b = (v & 0x7F) as u8;
                v >>= 7;
                let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
                out.push(if done { b } else { b | 0x80 });
                if done {
                    break;
                }
            }
        }
        fn sec(id: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![id];
            leb_u32(payload.len() as u32, &mut out);
            out.extend_from_slice(payload);
            out
        }
        fn enc_str(s: &str, out: &mut Vec<u8>) {
            leb_u32(s.len() as u32, out);
            out.extend_from_slice(s.as_bytes());
        }
        fn enc_type(params: &[u8], results: &[u8], out: &mut Vec<u8>) {
            out.push(0x60);
            leb_u32(params.len() as u32, out);
            out.extend_from_slice(params);
            leb_u32(results.len() as u32, out);
            out.extend_from_slice(results);
        }
        fn enc_body(locals: &[(u32, u8)], code: &[u8], out: &mut Vec<u8>) {
            let mut body = Vec::new();
            leb_u32(locals.len() as u32, &mut body);
            for &(cnt, vt) in locals {
                leb_u32(cnt, &mut body);
                body.push(vt);
            }
            body.extend_from_slice(code);
            body.push(0x0B);
            leb_u32(body.len() as u32, out);
            out.extend_from_slice(&body);
        }

        const I32: u8 = 0x7F;
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Types: 0=(i32,i32)->i32, 1=(i32)->i32
        let mut types = Vec::new();
        leb_u32(2, &mut types);
        enc_type(&[I32, I32], &[I32], &mut types);
        enc_type(&[I32], &[I32], &mut types);
        wasm.extend(sec(1, &types));

        // 4 functions: mem_rw, div_rem_guard, loop_mem_sum, high_data_load
        let mut funcs = Vec::new();
        leb_u32(4, &mut funcs);
        funcs.extend([0, 0, 1, 1]);
        wasm.extend(sec(3, &funcs));

        // 16 pages = 1 MiB linear memory (far above old 256 KiB cap)
        let mut mem = Vec::new();
        leb_u32(1, &mut mem);
        mem.push(0x00);
        leb_u32(16, &mut mem);
        wasm.extend(sec(5, &mem));

        // Exports: memory + 4 functions
        let mut exps = Vec::new();
        leb_u32(5, &mut exps);
        enc_str("memory", &mut exps);
        exps.push(0x02);
        leb_u32(0, &mut exps);
        for (i, n) in ["mem_rw", "div_rem_guard", "loop_mem_sum", "high_data_load"]
            .iter()
            .enumerate()
        {
            enc_str(n, &mut exps);
            exps.push(0x00);
            leb_u32(i as u32, &mut exps);
        }
        wasm.extend(sec(7, &exps));

        // Code
        let mut code = Vec::new();
        leb_u32(4, &mut code);

        // 0: mem_rw(off, val) -> writes val at 0x1000 + (off & 0x3FC), reads byte at 0x1000
        let mut c0 = Vec::new();
        c0.extend([0x20, 0x00, 0x41]);
        leb_i32(0x3FC, &mut c0);
        c0.extend([0x71, 0x41]);
        leb_i32(0x1000, &mut c0);
        c0.push(0x6A);
        c0.extend([0x20, 0x01, 0x36, 0x02, 0x00]); // i32.store
        c0.push(0x41);
        leb_i32(0x1000, &mut c0);
        c0.extend([0x28, 0x02, 0x00]); // i32.load
        enc_body(&[], &c0, &mut code);

        // 1: div_rem_guard(a, b) -> div_s(a, b) ^ rem_s(a, b)
        let mut c1 = Vec::new();
        c1.extend([0x20, 0x00, 0x20, 0x01, 0x6D]); // i32.div_s
        c1.extend([0x20, 0x00, 0x20, 0x01, 0x6F]); // i32.rem_s
        c1.push(0x73); // xor
        enc_body(&[], &c1, &mut code);

        // 2: loop_mem_sum(n) -> sum bytes from 0x1000 for min(n, 8)
        let mut c2 = Vec::new();
        c2.extend([
            0x20, 0x00, 0x41, 0x08, 0x4B, 0x04, 0x40, 0x41, 0x08, 0x21, 0x00, 0x0B,
        ]);
        c2.extend([0x02, 0x40, 0x03, 0x40]);
        c2.extend([0x20, 0x01, 0x20, 0x00, 0x4F, 0x0D, 0x01]);
        c2.extend([0x20, 0x02, 0x41]);
        leb_i32(0x1000, &mut c2);
        c2.extend([0x20, 0x01, 0x6A, 0x2D, 0x00, 0x00, 0x6A, 0x21, 0x02]);
        c2.extend([0x20, 0x01, 0x41, 0x01, 0x6A, 0x21, 0x01]);
        c2.extend([0x0C, 0x00, 0x0B, 0x0B, 0x20, 0x02]);
        enc_body(&[(2, I32)], &c2, &mut code);

        // 3: high_data_load(off) -> load i32 at 0x80000 + (off & 0xC)
        let mut c3 = Vec::new();
        c3.extend([0x41]);
        leb_i32(0x80000, &mut c3);
        c3.extend([0x20, 0x00, 0x41, 0x0C, 0x71, 0x6A, 0x28, 0x02, 0x00]);
        enc_body(&[], &c3, &mut code);
        wasm.extend(sec(10, &code));

        // Data section: 2 sparse active segments (0x1000 and 0x80000)
        let mut data = Vec::new();
        leb_u32(2, &mut data);
        data.push(0x00);
        data.push(0x41);
        leb_i32(0x1000, &mut data);
        data.push(0x0B);
        let seg1 = b"HOZ_WASM_SPARSE!";
        leb_u32(seg1.len() as u32, &mut data);
        data.extend_from_slice(seg1);
        data.push(0x00);
        data.push(0x41);
        leb_i32(0x80000, &mut data);
        data.push(0x0B);
        let seg2 = [
            0x11u8, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        leb_u32(seg2.len() as u32, &mut data);
        data.extend_from_slice(&seg2);
        wasm.extend(sec(11, &data));

        let analysis = Analysis::analyze(Arc::from(wasm.as_slice()), None, None).expect("analyze");
        let rep = certify_analysis(
            &analysis,
            None,
            None,
            "all",
            16,
            DEFAULT_MAX_STEPS,
            2,
            false,
            OracleMode::Wasmi,
            Some(10),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify 16-page wasm");
        assert_eq!(rep.differs, 0, "{:?}", rep.functions);
        assert_eq!(rep.compile_failed, 0, "{:?}", rep.functions);
        assert!(!rep.self_referential_oracle);
        assert_eq!(rep.oracles_available, vec!["wasmi"]);
        assert!(
            rep.agrees >= 4,
            "expected >= 4 agrees on 16-page wasm, got {}: {:?}",
            rep.agrees,
            rep.functions
        );
        for f in &rep.functions {
            if f.grade == CertifyGrade::Agrees {
                assert!(
                    f.reached_blocks > 0,
                    "expected reached_blocks > 0 for {f:?}"
                );
                assert_eq!(f.oracles_used, vec!["wasmi"]);
                assert!(!f.self_referential_oracle);
            }
        }
    }

    #[cfg(all(unix, target_arch = "x86_64"))]
    #[test]
    fn certify_full_crt_pie_multi_outparam_and_stubs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("holdout.c");
        let bin = dir.path().join("holdout");
        let c_code = r#"
#include <stdint.h>
static const uint32_t lut[8] = {11, 22, 33, 44, 55, 66, 77, 88};
__attribute__((noinline)) void write_pair(int32_t x, int32_t *a, int32_t *b) {
    *a = x * 3 + 1;
    *b = x ^ 0x55;
}
__attribute__((noinline)) uint32_t stack_anchor_sum(int32_t x) {
    int32_t a = 0, b = 0;
    write_pair(x, &a, &b);
    return (uint32_t)(a + b) + lut[x & 7];
}
int main(int argc, char **argv) {
    (void)argv;
    return (int)stack_anchor_sum(argc);
}
"#;
        std::fs::write(&src, c_code).expect("write src");
        let st = Command::new("gcc")
            .args([
                "-O2",
                "-fPIE",
                "-pie",
                src.to_str().unwrap(),
                "-o",
                bin.to_str().unwrap(),
            ])
            .status();
        let Ok(st) = st else {
            return;
        };
        if !st.success() {
            return;
        }
        let raw = std::fs::read(&bin).expect("read bin");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze");
        let rep = certify_analysis(
            &analysis,
            Some(&bin),
            None,
            "all",
            12,
            DEFAULT_MAX_STEPS,
            2,
            true,
            OracleMode::Auto,
            Some(32),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify full CRT PIE");
        assert_eq!(rep.compile_failed, 0, "{:?}", rep.functions);
        assert_eq!(rep.differs, 0, "{:?}", rep.functions);
        let sas = rep
            .functions
            .iter()
            .find(|f| f.name == "stack_anchor_sum")
            .expect("stack_anchor_sum present");
        assert_eq!(sas.grade, CertifyGrade::Agrees, "{sas:?}");
        assert_eq!(sas.oracles_used, vec!["native_x86_64"]);
        assert!(!sas.self_referential_oracle);
        if let Some(fini) = rep.functions.iter().find(|f| f.name == "_fini") {
            assert_eq!(fini.grade, CertifyGrade::Unchecked, "{fini:?}");
        }
    }

    #[test]
    fn certify_wasm_multivalue_and_internal_callee_holdout() {
        // Minimal valid WebAssembly module with:
        //   func 0 (internal): mix_helper(i32) -> i32 { return (x * 5) ^ 17; }
        //   func 1 (export "pair_divmod"): (i32, i32) -> (i32, i32) { return (a + b, a - b); }
        //   func 2 (export "call_helper"): (i32) -> i32 { return mix_helper(x) + 3; }
        let mut wasm: Vec<u8> = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
            out.push(id);
            out.push(payload.len() as u8);
            out.extend_from_slice(payload);
        };
        // Type section:
        //   type 0: (i32) -> (i32)
        //   type 1: (i32, i32) -> (i32, i32)
        push_sec(
            &mut wasm,
            1,
            &[
                2, // count
                0x60, 1, 0x7f, 1, 0x7f, // type 0
                0x60, 2, 0x7f, 0x7f, 2, 0x7f, 0x7f, // type 1
            ],
        );
        // Function section: func0=type0, func1=type1, func2=type0
        push_sec(&mut wasm, 3, &[3, 0, 1, 0]);
        // Export section: "pair_divmod" -> 1, "call_helper" -> 2
        let mut exp = vec![2u8];
        for (name, idx) in [("pair_divmod", 1u8), ("call_helper", 2u8)] {
            exp.push(name.len() as u8);
            exp.extend_from_slice(name.as_bytes());
            exp.push(0x00); // func export
            exp.push(idx);
        }
        push_sec(&mut wasm, 7, &exp);
        // Code section:
        let body0: &[u8] = &[
            0x00, // 0 locals
            0x20, 0x00, // local.get 0
            0x41, 0x05, // i32.const 5
            0x6c, // i32.mul
            0x41, 0x11, // i32.const 17
            0x73, // i32.xor
            0x0b, // end
        ];
        let body1: &[u8] = &[
            0x00, // 0 locals
            0x20, 0x00, 0x20, 0x01, 0x6a, // local.get 0; local.get 1; i32.add
            0x20, 0x00, 0x20, 0x01, 0x6b, // local.get 0; local.get 1; i32.sub
            0x0b, // end
        ];
        let body2: &[u8] = &[
            0x00, // 0 locals
            0x20, 0x00, // local.get 0
            0x10, 0x00, // call 0 (mix_helper)
            0x41, 0x03, // i32.const 3
            0x6a, // i32.add
            0x0b, // end
        ];
        let mut code = vec![3u8];
        for b in [body0, body1, body2] {
            code.push(b.len() as u8);
            code.extend_from_slice(b);
        }
        push_sec(&mut wasm, 10, &code);

        let dir = tempfile::tempdir().expect("tempdir");
        let wasm_path = dir.path().join("holdout_mv.wasm");
        std::fs::write(&wasm_path, &wasm).expect("write wasm");
        let analysis = Analysis::analyze(Arc::from(wasm), None, None).expect("analyze wasm");
        let rep = certify_analysis(
            &analysis,
            Some(&wasm_path),
            None,
            "all",
            12,
            DEFAULT_MAX_STEPS,
            2,
            false,
            OracleMode::Wasmi,
            Some(10),
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify multivalue wasm");
        assert_eq!(rep.compile_failed, 0, "{:?}", rep.functions);
        assert_eq!(rep.differs, 0, "{:?}", rep.functions);
        assert!(!rep.self_referential_oracle);
        for name in ["pair_divmod", "call_helper"] {
            let f = rep
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing export {name}: {:?}", rep.functions));
            assert_eq!(f.grade, CertifyGrade::Agrees, "{name}: {f:?}");
            assert!(!f.self_referential_oracle);
            assert!(f.oracles_used.iter().any(|o| o == "wasmi"));
        }
    }

    #[test]
    fn certify_qemu_oracle_mode_and_elf_classification() {
        assert_eq!(OracleMode::parse("qemu"), Ok(OracleMode::Qemu));
        let mut eh64 = vec![0u8; 64];
        eh64[0..4].copy_from_slice(b"\x7fELF");
        eh64[4] = 2;
        eh64[5] = 1;
        eh64[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        assert_eq!(classify_elf_target(&eh64), Ok(ElfDynKind::StaticExec));

        let src = r#"
#include <stdint.h>
int64_t mix_arith(int64_t a, int64_t b) {
    if (a > b) return (a ^ b) + 7;
    return (a + b) * 3;
}
int64_t bump_ptr(int64_t *p, int64_t d) {
    if (!p) return -1;
    int64_t old = *p;
    *p = old + d;
    return old;
}
int main(void) { int64_t x = 1; int64_t y = bump_ptr(&x, 2); return (int)(mix_arith(x, 4) + y); }
"#;
        for (cc, arch_flags, emu, label) in [
            (
                "aarch64-linux-gnu-gcc",
                &[][..],
                "qemu-aarch64",
                "qemu_aarch64",
            ),
            (
                "riscv64-linux-gnu-gcc",
                &["-march=rv64gc"][..],
                "qemu-riscv64",
                "qemu_riscv64",
            ),
        ] {
            if Command::new(cc)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_err()
                || Command::new(emu)
                    .arg("--version")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_err()
            {
                continue;
            }
            let dir = tempfile::tempdir().expect("tempdir");
            let c_path = dir.path().join("holdout.c");
            let bin_path = dir.path().join("holdout.elf");
            std::fs::write(&c_path, src).expect("write c");
            let st = Command::new(cc)
                .arg("-O2")
                .args(arch_flags)
                .args([
                    "-static",
                    c_path.to_str().unwrap(),
                    "-o",
                    bin_path.to_str().unwrap(),
                ])
                .status()
                .expect("run cross cc");
            assert!(st.success(), "{cc} failed");
            let bytes = std::fs::read(&bin_path).expect("read elf");
            let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze elf");
            // Safe default without --unsafe-host-exec must remain self-referential tentative_zir_agrees.
            let safe_rep = certify_analysis(
                &analysis,
                Some(&bin_path),
                None,
                "mix_arith",
                8,
                DEFAULT_MAX_STEPS,
                1,
                false,
                OracleMode::Auto,
                None,
                DEFAULT_TIMEOUT_MS,
            )
            .expect("safe certify");
            assert!(safe_rep.self_referential_oracle, "{label} safe");
            assert_eq!(safe_rep.agrees, 0, "{label} safe");

            let rep = certify_analysis(
                &analysis,
                Some(&bin_path),
                None,
                "mix_arith",
                8,
                DEFAULT_MAX_STEPS,
                1,
                true,
                OracleMode::Qemu,
                None,
                DEFAULT_TIMEOUT_MS,
            )
            .expect("qemu certify");
            assert!(!rep.self_referential_oracle, "{label}: {rep:?}");
            assert_eq!(rep.agrees, 1, "{label}: {rep:?}");
            assert_eq!(rep.differs, 0, "{label}: {rep:?}");
            assert_eq!(rep.compile_failed, 0, "{label}: {rep:?}");
            assert!(
                rep.oracles_available.iter().any(|o| o == label),
                "{label}: {rep:?}"
            );
        }
    }

    #[test]
    fn certify_preserves_array_lvalue_macro_for_rodata_and_marks_raw_va_or_syscall_unchecked() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        let mut bytes = vec![0u8; 0x3000];
        // .text at 0x1000: mov eax, edi; ret
        bytes[0..3].copy_from_slice(&[0x89, 0xf8, 0xc3]);
        // .rodata at 0x2000: 16 bytes
        bytes[0x1000..0x1008].copy_from_slice(&8u64.to_le_bytes());
        layout.slice = 0..bytes.len();
        layout.entry = Some(0x1000);
        layout.sections.push(zeus_core::arch::Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(zeus_core::arch::Section {
            group: "Memory".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 0x1000,
            offset: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});

        // 1. Array-lvalue macro for rodata global allows unary `&g_2000` under gcc -std=c11.
        let c_body = "\
#include <stdint.h>
uint64_t sub_1000(int32_t arg0) {
    #define g_2000 (*(const uint8_t (*)[4096])0x2000ULL)
    if (arg0 < 0 || *(uint64_t *)(&g_2000) <= (uint64_t)arg0) return 0;
    return (uint64_t)arg0;
}";
        let sig = parse_c_signature(c_body).expect("parse sig");
        let prep = prepare_cand_c(&analysis, c_body, &sig, true);
        assert!(
            prep.cand_src
                .contains("#define g_2000 (*(const uint8_t (*)[4096])__hoz_g_g_2000)"),
            "expected array-lvalue macro:\n{}",
            prep.cand_src
        );
        let gcc_ok = Command::new("gcc")
            .args(["-std=c11", "-fsyntax-only", "-x", "c", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(prep.cand_src.as_bytes())?;
                }
                child.wait_with_output()
            })
            .expect("run gcc");
        assert!(
            gcc_ok.status.success(),
            "expected gcc -std=c11 -fsyntax-only to succeed:\n{}\n{}",
            String::from_utf8_lossy(&gcc_ok.stderr),
            prep.cand_src
        );

        // 2. Verify raw-VA jump and direct kernel syscall functions compile-check as Unchecked.
        let dir = tempfile::tempdir().expect("tempdir");
        let src = r#"
#include <stdint.h>
#include <sys/syscall.h>
__attribute__((noinline)) long sys_wrapper(int fd) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(SYS_close), "D"(fd) : "rcx", "r11", "memory");
    return r;
}
int main(void) { return (int)sys_wrapper(-1); }
"#;
        let c_path = dir.path().join("sys.c");
        let bin_path = dir.path().join("sys.elf");
        std::fs::write(&c_path, src).expect("write c");
        let st = Command::new("gcc")
            .args([
                "-O2",
                c_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("compile sys");
        assert!(st.success());
        let sys_bytes = std::fs::read(&bin_path).expect("read elf");
        let sys_analysis = Analysis::analyze(Arc::from(sys_bytes), None, None).expect("analyze");
        let rep = certify_analysis(
            &sys_analysis,
            Some(&bin_path),
            None,
            "sys_wrapper",
            4,
            DEFAULT_MAX_STEPS,
            1,
            false,
            OracleMode::Auto,
            None,
            DEFAULT_TIMEOUT_MS,
        )
        .expect("certify sys_wrapper");
        assert_eq!(rep.compile_failed, 0, "{rep:?}");
        assert_eq!(rep.differs, 0, "{rep:?}");
        assert_eq!(rep.unchecked, 1, "{rep:?}");
        assert!(
            rep.functions[0]
                .blind_spots
                .iter()
                .any(|b| b == "direct_kernel_syscall"),
            "{rep:?}"
        );
    }

    #[test]
    fn prepare_cand_c_renames_self_address_and_recursion_only() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.entry = Some(0x1000);
        let analysis = Analysis::with_layout(Arc::from(vec![0u8; 64]), layout, &mut |_| {});
        let c_body = r#"#include <stdint.h>
uint64_t sub_9DEC0(void *ctx) {
    const char *s = "sub_9DEC0";
    if (ctx != 0 && ((struct { int sub_9DEC0; } *)ctx)->sub_9DEC0) {
        return sub_9DEC0(0);
    }
    return (uint64_t)(uintptr_t)&sub_9DEC0;
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");
        let prep = prepare_cand_c(&analysis, c_body, &sig, true);
        assert_eq!(prep.entry_sym, "hoz_cand_entry");
        assert!(prep.cand_src.contains("uint64_t hoz_cand_entry(void *ctx)"));
        assert!(prep.cand_src.contains("return hoz_cand_entry(0);"));
        assert!(prep.cand_src.contains("&hoz_cand_entry;"));
        assert!(prep.cand_src.contains("\"sub_9DEC0\""));
        assert!(prep.cand_src.contains("->sub_9DEC0)"));
    }

    #[test]
    fn prepare_cand_c_intercepts_std_extern_alloc_in_zir_mode() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.entry = Some(0x1000);
        let analysis = Analysis::with_layout(Arc::from(vec![0u8; 64]), layout, &mut |_| {});
        let c_body = r#"#include <stdint.h>
#include <stddef.h>
uint8_t *sub_4FA50(uint8_t *arg0, uint64_t arg1) {
    extern void free(void *);
    extern void *realloc(void *, size_t);
    if (arg1 == 0) {
        free(arg0);
        return 0;
    }
    return realloc(arg0, arg1);
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");
        let prep = prepare_cand_c(&analysis, c_body, &sig, false);
        assert!(
            prep.cand_src
                .contains("#define free(...) hoz_libc_free(__VA_ARGS__)")
        );
        assert!(
            prep.cand_src
                .contains("#define realloc(...) hoz_libc_realloc(__VA_ARGS__)")
        );
        assert!(!prep.cand_src.contains("extern void free(void *);"));
        assert!(
            !prep
                .cand_src
                .contains("extern void *realloc(void *, size_t);")
        );
    }

    #[test]
    fn prepare_cand_c_includes_ctype_and_expands_byte_tables() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.sections.push(zeus_core::arch::Section {
            group: "ELF".into(),
            name: ".data".into(),
            address: 0x20000,
            size: 1024,
            offset: 0,
            file_size: 1024,
            executable: false,
            writable: true,
            data: None,
        });
        let mut bytes = vec![0u8; 1024];
        bytes[0] = 0x11;
        bytes[512] = 0x77;
        let analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
        let c_body = r#"#include <stdint.h>
uint64_t sub_1000(uint32_t arg0) {
    static uint8_t g_20000[64];
    return g_20000[arg0];
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");
        let prep = prepare_cand_c(&analysis, c_body, &sig, false);
        assert!(prep.cand_src.contains("#include <ctype.h>"));
        assert!(prep.cand_src.contains("static const uint8_t g_20000[4096]"));
        assert!(prep.cand_src.contains("0x77"));
        assert_eq!(prep.bin_va_range, Some((0x20000, 0x20400)));
        let ctype_c = r#"#include <stdint.h>
uint64_t sub_2000(uint8_t *arg0) {
    __attribute__((weak)) extern void *__ctype_toupper_loc ( );
    #define __ctype_toupper_loc(...) ((__ctype_toupper_loc) ? (__ctype_toupper_loc)(__VA_ARGS__) : 0)
    uint64_t *p = __ctype_toupper_loc();
    return (uint64_t)(uintptr_t)p;
}
"#;
        let ctype_sig = parse_c_signature(ctype_c).expect("parse ctype sig");
        let ctype_prep = prepare_cand_c(&analysis, ctype_c, &ctype_sig, true);
        assert!(
            ctype_prep
                .cand_src
                .contains("#define __ctype_toupper_loc() ((void *)(__ctype_toupper_loc)())")
        );

        let gs_c = r#"#include <stdint.h>
struct auto_s_test_0 { uint32_t field_0; uint32_t field_4; };
uint32_t sub_3000(void) {
    static struct auto_s_test_0 g_20000;
    return g_20000.field_0;
}
"#;
        let gs_sig = parse_c_signature(gs_c).expect("parse gs sig");
        let gs_native = prepare_cand_c(&analysis, gs_c, &gs_sig, true);
        assert!(
            gs_native
                .cand_src
                .contains("#define g_20000 (*(struct auto_s_test_0 *)__hoz_g_g_20000)"),
            "native wrapper missing struct global define:\n{}",
            gs_native.cand_src
        );
        assert!(
            gs_native
                .native_global_binds
                .iter()
                .any(|g| g.sym == "g_20000" && g.va == 0x20000)
        );
        let gs_zir = prepare_cand_c(&analysis, gs_c, &gs_sig, false);
        assert!(
            gs_zir.cand_src.contains("__hoz_gs_20000"),
            "zir wrapper missing static struct global backing array:\n{}",
            gs_zir.cand_src
        );
    }

    #[test]
    fn low_va_zir_oracle_executes_loop_without_null_page_trap() {
        // x86-64 multi-block loop at VA 0x940 (< 0x1000):
        //   0x940: xor eax, eax      (31 c0)
        //   0x942: test rdi, rdi     (48 85 ff)
        //   0x945: jz 0x94f          (74 08)
        //   0x947: add eax, 3        (83 c0 03)
        //   0x94a: dec rdi           (48 ff cf)
        //   0x94d: jnz 0x947         (75 f8)
        //   0x94f: ret               (c3)
        let code: &[u8] = &[
            0x31, 0xc0, 0x48, 0x85, 0xff, 0x74, 0x08, 0x83, 0xc0, 0x03, 0x48, 0xff, 0xcf, 0x75,
            0xf8, 0xc3,
        ];
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            zeus_core::arch::Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.sections.push(zeus_core::arch::Section {
            group: "ELF".into(),
            name: ".text".into(),
            address: 0x7c0,
            size: 0x300,
            offset: 0x7c0,
            file_size: 0x300,
            executable: true,
            writable: false,
            data: None,
        });
        let mut bytes = vec![0u8; 0x1000];
        bytes[0x940..0x940 + code.len()].copy_from_slice(code);
        layout.slice = 0..bytes.len();
        let mut analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
        assert!(
            analysis.define_code(0x940, code.len(), Some("low_va_loop".into()))
                || analysis.function(0x940).is_some()
        );
        let sig = parse_c_signature("uint32_t low_va_loop(uint64_t arg0) { return 0; }")
            .expect("parse sig");
        let graph = PointerGraph::default();
        let (outcomes, covered, _block_vas) =
            run_zir_oracle(&analysis, 0x940, &sig, &graph, &[], false, 10, 10_000)
                .expect("run_zir_oracle");
        assert_eq!(outcomes.len(), 10);
        for (k, out) in outcomes.iter().enumerate() {
            let expected = (rust_seed_scalar(k, 0, false).wrapping_mul(3)) & 0xFFFF_FFFF;
            match out {
                Some(VecRun::Ok { ret, .. }) => assert_eq!(*ret, expected, "vector {k}"),
                other => panic!("vector {k} unexpectedly trapped or missing: {other:?}"),
            }
        }
        assert!(
            covered.len() > 1,
            "expected loop blocks to be covered at low VA, got {covered:?}"
        );
    }

    #[test]
    fn sandbox_seccomp_and_signal_hygiene_present_and_survives_hugetlb() {
        assert!(SANDBOX_HELPERS_C.contains("HOZ_MADVISE_RULES"));
        assert!(SANDBOX_HELPERS_C.contains("__NR_madvise"));
        assert!(SANDBOX_HELPERS_C.contains("SECCOMP_RET_ERRNO"));
        assert!(SANDBOX_HELPERS_C.contains("hoz_jmp_armed"));
        assert!(NATIVE_ORACLE_MAIN_C.contains("setvbuf(stdout,NULL,_IONBF,0)"));
        assert!(NATIVE_ORACLE_MAIN_C.contains("setvbuf(stderr,NULL,_IONBF,0)"));
        assert!(NATIVE_ORACLE_MAIN_C.contains("hoz_jmp_armed=1"));
        assert!(NATIVE_ORACLE_MAIN_C.contains("hoz_jmp_armed=0"));

        let sig = parse_c_signature("uint32_t f(uint32_t x) { return x; }").expect("sig");
        let graph = PointerGraph::default();
        let drv_src = build_c_driver_src(
            &sig,
            &graph,
            4,
            false,
            false,
            false,
            None,
            "f",
            None,
            &[],
            None,
            None,
        );
        assert!(drv_src.contains("setvbuf(stdout, NULL, _IONBF, 0)"));
        assert!(drv_src.contains("hoz_jmp_armed = 1"));
        assert!(drv_src.contains("hoz_jmp_armed = 0"));

        #[cfg(target_os = "linux")]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let so_src = dir.path().join("t.c");
            let so_path = dir.path().join("t.so");
            std::fs::write(
                &so_src,
                "#include <stdint.h>\nuint32_t hoz_test_add(uint32_t x){return x+7u;}\n",
            )
            .expect("write t.c");
            let cc_so = Command::new("cc")
                .args(["-shared", "-fPIC", "-O2"])
                .arg(&so_src)
                .args(["-o"])
                .arg(&so_path)
                .status()
                .expect("cc -shared");
            assert!(cc_so.success(), "failed to build test shared library");

            let oracle_src = format!(
                "{NATIVE_ORACLE_C}\n{SANDBOX_HELPERS_C}\n#define HOZ_BUMP_SIZE 1048576ULL\n{C_VECTOR_SEED_HELPERS}\n{C_DL_PHDR_HELPER}\n{C_NATIVE_LIBC_INTERPOSE}\n{NATIVE_ORACLE_MAIN_C}"
            );
            let o_c = dir.path().join("oracle.c");
            let o_bin = dir.path().join("oracle");
            std::fs::write(&o_c, oracle_src).expect("write oracle.c");
            let cc_o = Command::new("cc")
                .args(["-fPIE", "-pie", "-O1", "-fno-builtin", "-rdynamic"])
                .arg(&o_c)
                .args(["-ldl", "-o"])
                .arg(&o_bin)
                .status()
                .expect("cc oracle");
            assert!(cc_o.success(), "failed to build oracle binary");

            for run in 0..10 {
                let probe = Command::new(&o_bin)
                    .env("GLIBC_TUNABLES", "glibc.malloc.hugetlb=1")
                    .arg(&so_path)
                    .args(["--probe", "0"])
                    .output()
                    .expect("run probe");
                assert!(
                    probe.status.success(),
                    "run {run}: probe failed with {:?}, stderr={}",
                    probe.status,
                    String::from_utf8_lossy(&probe.stderr)
                );
            }
        }
    }

    #[test]
    fn prepare_cand_c_binds_extern_u8_array_low_va_rodata_for_zir_and_native() {
        let mut layout = zeus_core::arch::Layout::new(
            "ELF",
            Architecture::Arm64,
            zeus_core::arch::Endian::Little,
            64,
        );
        layout.sections.push(zeus_core::arch::Section {
            group: "ELF".into(),
            name: ".rodata".into(),
            address: 0x830,
            size: 0x20,
            offset: 0,
            file_size: 0x20,
            executable: false,
            writable: false,
            data: None,
        });
        layout.symbols.push(zeus_core::arch::Symbol {
            name: "sbox16".into(),
            address: Some(0x840),
            kind: zeus_core::arch::SymbolKind::Data,
            size: 16,
        });
        layout.slice = 0..0x20;
        let mut bytes = vec![0u8; 0x20];
        let sbox: [u8; 16] = [
            0x6, 0x4, 0xc, 0x5, 0x0, 0x7, 0x2, 0xe, 0x1, 0xf, 0x3, 0xd, 0x8, 0xa, 0x9, 0xb,
        ];
        bytes[0x10..0x20].copy_from_slice(&sbox);
        let analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
        let c_body = r#"#include <stdint.h>
uint64_t lookup_mix(uint32_t arg0) {
    extern uint8_t sbox16[];
    return *(sbox16 + (arg0 & 0xF));
}
"#;
        let sig = parse_c_signature(c_body).expect("parse sig");

        let zir_prep = prepare_cand_c(&analysis, c_body, &sig, false);
        assert!(
            zir_prep
                .cand_src
                .contains("static uint8_t __hoz_ext_sbox16[16] = { 0x06, 0x04, 0x0C, 0x05"),
            "expected mapped byte array for sbox16 in ZIR mode:\n{}",
            zir_prep.cand_src
        );
        assert!(
            zir_prep
                .cand_src
                .contains("#define sbox16 __hoz_ext_sbox16"),
            "expected array macro alias for sbox16 in ZIR mode:\n{}",
            zir_prep.cand_src
        );
        assert!(
            !zir_prep.cand_src.contains("uintptr_t __hoz_extptr_sbox16"),
            "extern uint8_t[] must not degrade to uintptr_t in ZIR mode:\n{}",
            zir_prep.cand_src
        );

        let nat_prep = prepare_cand_c(&analysis, c_body, &sig, true);
        assert!(
            nat_prep
                .cand_src
                .contains("uint8_t *__hoz_g_sbox16 = NULL;\n#define sbox16 __hoz_g_sbox16"),
            "expected native pointer binding for sbox16:\n{}",
            nat_prep.cand_src
        );
        assert!(
            nat_prep
                .native_global_binds
                .iter()
                .any(|g| g.sym == "sbox16" && g.va == 0x840 && !g.is_writable),
            "expected NativeGlobalBind for sbox16 at 0x840, got {:?}",
            nat_prep.native_global_binds
        );
    }

    #[test]
    fn certify_preamble_bit_helpers_and_void_dtor_and_aslr_pointer_checks() {
        assert!(C_CAND_PREAMBLE.contains("static inline uint32_t lzcount(uint32_t x)"));
        assert!(C_CAND_PREAMBLE.contains("static inline uint32_t tzcount(uint32_t x)"));
        assert!(C_CAND_PREAMBLE.contains("static inline uint32_t popcount(uint64_t x)"));
        assert!(!C_CAND_PREAMBLE.contains("#pragma GCC diagnostic"));

        // C++ void destructors omit stale caller-saved rax; regular functions do not.
        assert!(is_cpp_void_destructor_name("_ZNSt18bad_variant_accessD1Ev"));
        assert!(is_cpp_void_destructor_name("_ZN7DiamondD0Ev"));
        assert!(is_cpp_void_destructor_name("_ZN3FooD2Ev@plt"));
        assert!(is_cpp_void_destructor_name(
            "std::bad_variant_access::~bad_variant_access()"
        ));
        assert!(!is_cpp_void_destructor_name("cpp_diamond_dispatch"));
        assert!(!is_cpp_void_destructor_name("_ZN3Foo3getEv"));

        // ASLR pointer pairs distinguish relocated user-space pointers from real integer mismatches.
        assert!(is_aslr_tls_pointer_pair(0x5c53_27b4_1100, 0x5957_9ff6_80f0));
        assert!(is_aslr_tls_pointer_pair(0x5555_5556_2850, 0x5555_5556_4840));
        assert!(!is_aslr_tls_pointer_pair(
            0x5555_5556_2850,
            0x5555_5556_2850
        ));
        assert!(!is_aslr_tls_pointer_pair(0x0, 0x5555_5556_2850));
        assert!(!is_aslr_tls_pointer_pair(0x10, 0x20));
        assert!(!is_aslr_tls_pointer_pair(0x0757_e1c5, 0x04db_dcb19));
    }
}
