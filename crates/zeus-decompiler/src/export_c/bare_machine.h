#ifndef HOZ_MACHINE_H
#define HOZ_MACHINE_H

#include "hoz_runtime.h"

#ifndef HOZ_SRAM_BASE
#define HOZ_SRAM_BASE 0x20000000u
#endif

enum {
    HOZ_MEMORY_SLOTS = 65536,
    HOZ_MAX_DEPTH = 64,
    HOZ_DIRTY_TRACK_LIMIT = 16384,
    HOZ_SRAM_SIZE = 131072u,
    HOZ_SRAM_PAGE_SHIFT = 9u,
    HOZ_BB_WORDS = 8192
};

typedef enum {
    HOZ_MMIO_CONSTANT = 0,
    HOZ_MMIO_MASK_SATISFY = 1,
    HOZ_MMIO_PASSTHROUGH = 2,
    HOZ_MMIO_TOGGLE = 3,
    HOZ_MMIO_FUZZ_STREAM = 4,
    HOZ_MMIO_MONOTONIC = 5,
    HOZ_MMIO_BITFIELD = 6
} hoz_mmio_model_kind;

typedef struct {
    uint32_t address;
    unsigned width;
    hoz_mmio_model_kind kind;
    uint64_t val_a;
    uint64_t val_b;
    uint64_t base_val;
    uint64_t val_c;
    uint64_t val_d;
    uint32_t coupled_addr;
    uint8_t fifo_shift;
    uint64_t fifo_mask;
    uint64_t release_mask;
    uint64_t last_written;
    uint64_t read_count;
    uint64_t fifo_level;
    bool has_written;
} hoz_mmio_model_entry;

typedef struct {
    uint32_t address;
    uint8_t value;
    bool used;
} hoz_mem_cell;

typedef struct {
    uint32_t address;
    const uint64_t *reads;
    unsigned read_count, cursor;
    bool latched;
    uint64_t value;
} hoz_mmio_register;

typedef struct {
    uint32_t address;
    unsigned width;
    uint64_t value;
} hoz_mmio_write;

typedef struct {
    uint64_t registers[HOZ_REGISTER_COUNT];
    hoz_mem_cell memory[HOZ_MEMORY_SLOTS];
    uint8_t sram[HOZ_SRAM_SIZE];
    uint64_t sram_dirty[4];
    uint8_t cov_map[65536];
    uint64_t bb_seen[HOZ_BB_WORDS];
    uint64_t context[2][HOZ_MAX_DEPTH][16];
    unsigned context_depth[2], memory_used, depth;
    uint32_t steps_left;
    uint32_t steps_executed;
    hoz_mmio_register *mmio;
    hoz_mmio_write *mmio_log;
    unsigned mmio_count, mmio_limit, mmio_written;
    hoz_mmio_model_entry *mmio_models;
    unsigned mmio_model_count;
    const uint8_t *fuzz_buf;
    unsigned fuzz_len, fuzz_cursor;
    uint16_t dirty_slots[HOZ_DIRTY_TRACK_LIMIT];
    unsigned dirty_count;
    bool dirty_overflow;
    bool sram_initialized;
    uint32_t link_address;
    bool link_valid;
    bool failed;
    bool budget_exhausted;
    bool fuzz_mode;
    uint8_t fail_reason;
    uint8_t fault_kind;
    uint32_t fault_pc;
    uint32_t fault_addr;
    uint32_t active_bb_pc;
    uint32_t prev_bb;
    uint32_t mmio_fallback_ctr;
    uint32_t mmio_toggle_period;
    uint32_t dma_cand_periph[8];
    uint32_t dma_cand_addr[8];
    uint32_t dma_cand_len[8];
    unsigned dma_cand_count;
    bool irq_enabled;
    uint32_t irq_period;
    uint32_t next_irq_step;
    uint32_t irqs_fired;
    uint32_t max_irqs;
    uint32_t irq_vec_idx;
    unsigned irq_count;
    const uint32_t *irq_handlers;
    const uint16_t *irq_vec_nums;
    uint32_t nvic_iser[8];
    uint32_t systick_handler;
    uint32_t tricore_csfr_id[32];
    uint32_t tricore_csfr_val[32];
    unsigned tricore_csfr_count;
    uint32_t ppc_spr[1024];
    uint32_t arm_cp15_id[32];
    uint32_t arm_cp15_val[32];
    unsigned arm_cp15_count;
    uint32_t trap_count;
    uint32_t last_trap;
    uint32_t hw_clk_written[12];
    bool boot_probe;
    bool warm_ready;
    uint32_t warm_entry;
    uint32_t boot_top_vas[32];
    uint8_t boot_top_counts[32];
    unsigned boot_top_len;
    uint32_t boot_trap_mark;
} hoz_state;

void hoz_reset(hoz_state *s, uint32_t steps);
void hoz_fast_reset(hoz_state *s, uint32_t steps);
uint64_t hoz_run(hoz_state *s, uint32_t entry);
uint64_t hoz_mem_read(hoz_state *s, uint32_t address, unsigned size);
void hoz_mem_write(hoz_state *s, uint32_t address, uint64_t value, unsigned size);
void hoz_seed_byte(hoz_state *s, uint32_t address, uint8_t value);
uint8_t hoz_peek_byte(hoz_state *s, uint32_t address);
uint64_t hoz_mmio_model_read(hoz_state *s, uint32_t address, unsigned size, bool *handled);
void hoz_mmio_model_write(hoz_state *s, uint32_t address, uint64_t value, unsigned size, bool *handled);
void hoz_attach_synthesized_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len);
void hoz_snapshot_mmio_models(hoz_state *s);
void hoz_restore_warm_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len);
void hoz_call_irq(hoz_state *s, uint32_t handler);
void hoz_on_wfi(hoz_state *s);

static inline void hoz_cov_hit(hoz_state *s, uint32_t bb_id, uint32_t bb_pc) {
    s->active_bb_pc = bb_pc;
    if (bb_id < (uint32_t)HOZ_BB_WORDS * 64u) {
        s->bb_seen[bb_id >> 6] |= (UINT64_C(1) << (bb_id & 63u));
    }
    const uint32_t edge = (s->prev_bb ^ bb_id) & 0xFFFFu;
    if (s->cov_map[edge] < 255u) {
        ++s->cov_map[edge];
    }
    s->prev_bb = (bb_id >> 1) & 0xFFFFu;
}

static inline bool hoz_step_n(hoz_state *s, uint32_t n) {
    if (s->failed || s->budget_exhausted) {
        return false;
    }
    if (s->steps_left <= n) {
        s->steps_left = 0;
        s->budget_exhausted = true;
        if (!s->fuzz_mode) {
            s->failed = true;
            if (s->fail_reason == 0u) s->fail_reason = 2u;
        }
        return false;
    }
    s->steps_left -= n;
    s->steps_executed += n;
    if (s->fuzz_mode && s->irq_enabled && (s->irq_count > 0u || s->systick_handler != 0u) &&
        s->steps_executed >= s->next_irq_step && s->irqs_fired < s->max_irqs) {
        hoz_on_wfi(s);
    }
    return true;
}

static inline void hoz_rh850_reserve(hoz_state *s, uint32_t address) {
    s->link_address = address;
    s->link_valid = true;
}

static inline uint32_t hoz_rh850_store_conditional(hoz_state *s, uint32_t address) {
    const bool success = s->link_valid && s->link_address == address;
    s->link_valid = false;
    return success;
}

static inline bool hoz_step(hoz_state *s) {
    if (s->failed || s->budget_exhausted) {
        return false;
    }
    if (s->steps_left == 0) {
        s->budget_exhausted = true;
        if (!s->fuzz_mode) {
            s->failed = true;
            if (s->fail_reason == 0u) s->fail_reason = 2u;
        }
        return false;
    }
    --s->steps_left;
    ++s->steps_executed;
    return true;
}

static inline void hoz_write_pair(hoz_state *s, unsigned low, unsigned high, uint64_t value) {
    s->registers[low] = (uint32_t)value;
    s->registers[high] = value >> 32;
}

static inline int64_t hoz_sign_extend(uint64_t bits, unsigned width) {
    const uint64_t mask = width == 64 ? UINT64_MAX : ((UINT64_C(1) << width) - 1);
    bits &= mask;
    if ((bits >> (width - 1)) == 0) return (int64_t)bits;
    return -1 - (int64_t)(~bits & mask);
}

static inline uint64_t hoz_pack32(uint32_t high, uint32_t low) {
    return ((uint64_t)high << 32) | low;
}

static inline uint64_t hoz_tricore_crc32(uint32_t seed, uint32_t word) {
    uint32_t crc = ~seed;
    for (unsigned i = 0; i < 4; ++i) {
        crc ^= (uint8_t)(word >> (24 - 8 * i));
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ ((crc & 1u) ? UINT32_C(0xedb88320) : 0u);
        }
    }
    return ~crc;
}

static inline uint64_t hoz_tricore_crcn(uint32_t seed, uint32_t data) {
    uint32_t crc = seed ^ (data & 0xffffu);
    for (unsigned bit = 0; bit < 16; ++bit) {
        crc = (crc << 1) ^ ((crc & 0x8000u) ? 0x1021u : 0u);
    }
    return crc & 0xffffu;
}

static inline uint64_t hoz_tricore_pack(uint32_t psw, uint64_t pair, uint32_t d_sign) {
    const int32_t exp = (int32_t)(uint32_t)(pair >> 32);
    const uint32_t mant = (uint32_t)pair;
    const uint32_t sign = d_sign & UINT32_C(0x80000000);
    const uint32_t psw_c = psw >> 31;
    const uint32_t flag_rnd = ((mant >> 7) & 1u) & (((mant >> 8) & 1u) | ((mant & 0x7fu) != 0u) | psw_c);
    uint32_t exp_frac;
    if ((mant >> 31) == 0u && exp == 255) {
        exp_frac = UINT32_C(0x7f800000) | ((mant >> 8) & UINT32_C(0x007fffff));
    } else if ((mant >> 31) != 0u && exp >= 127) {
        exp_frac = UINT32_C(0x7f800000);
    } else if (((mant >> 31) != 0u && exp <= -128) || mant == 0u) {
        exp_frac = 0u;
    } else {
        const uint32_t temp_exp = (mant >> 31) == 0u ? 0u : (uint32_t)(exp + 128);
        exp_frac = ((temp_exp << 23) | ((mant >> 8) & UINT32_C(0x007fffff))) + flag_rnd;
    }
    return (uint64_t)(sign | (exp_frac & UINT32_C(0x7fffffff)));
}

static inline uint64_t hoz_tricore_unpack(uint32_t bits) {
    const int32_t fp_exp = (int32_t)((bits >> 23) & 0xffu);
    const uint32_t fp_frac = bits & UINT32_C(0x007fffff);
    int32_t exp;
    uint32_t mant;
    if (fp_exp == 255) {
        exp = 255;
        mant = fp_frac << 8;
    } else if (fp_exp == 0) {
        if (fp_frac == 0u) {
            exp = 0;
            mant = 0u;
        } else {
            exp = -127;
            mant = fp_frac << 8;
        }
    } else {
        exp = fp_exp - 128;
        mant = UINT32_C(0x80000000) | (fp_frac << 8);
    }
    return hoz_pack32((uint32_t)exp, mant);
}

static inline void hoz_tricore_csfr_init(hoz_state *s) {
    if (s->tricore_csfr_count != 0u) return;
    s->tricore_csfr_id[0] = 0xfe20u; s->tricore_csfr_val[0] = UINT32_C(0x80000200);
    s->tricore_csfr_id[1] = 0xfe24u; s->tricore_csfr_val[1] = UINT32_C(0x80000100);
    s->tricore_csfr_id[2] = 0xfe2cu; s->tricore_csfr_val[2] = 0u;
    s->tricore_csfr_count = 3u;
}

static inline uint32_t hoz_tricore_csfr_read(hoz_state *s, uint32_t id) {
    hoz_tricore_csfr_init(s);
    for (unsigned i = 0; i < s->tricore_csfr_count; ++i) {
        if (s->tricore_csfr_id[i] == id) return s->tricore_csfr_val[i];
    }
    return 0u;
}

static inline void hoz_tricore_csfr_write(hoz_state *s, uint32_t id, uint32_t val) {
    hoz_tricore_csfr_init(s);
    for (unsigned i = 0; i < s->tricore_csfr_count; ++i) {
        if (s->tricore_csfr_id[i] == id) { s->tricore_csfr_val[i] = val; return; }
    }
    if (s->tricore_csfr_count < 32u) {
        s->tricore_csfr_id[s->tricore_csfr_count] = id;
        s->tricore_csfr_val[s->tricore_csfr_count] = val;
        ++s->tricore_csfr_count;
    }
}

static inline uint32_t hoz_tricore_mfcr_ex(hoz_state *s, uint32_t id, unsigned pcxi, unsigned psw,
                                           unsigned fcx, unsigned lcx) {
    switch (id) {
        case 0xfe00u: return (uint32_t)s->registers[pcxi];
        case 0xfe04u: return (uint32_t)s->registers[psw];
        case 0xfe38u: return (uint32_t)s->registers[fcx];
        case 0xfe3cu: return (uint32_t)s->registers[lcx];
        default: return hoz_tricore_csfr_read(s, id);
    }
}

static inline void hoz_tricore_mtcr_ex(hoz_state *s, uint32_t id, uint32_t val, unsigned pcxi,
                                       unsigned psw, unsigned fcx, unsigned lcx) {
    switch (id) {
        case 0xfe00u: s->registers[pcxi] = val; return;
        case 0xfe04u: s->registers[psw] = val; return;
        case 0xfe38u: s->registers[fcx] = val; return;
        case 0xfe3cu: s->registers[lcx] = val; return;
        default: hoz_tricore_csfr_write(s, id, val); return;
    }
}

static inline void hoz_tricore_disable(hoz_state *s) {
    hoz_tricore_csfr_write(s, 0xfe2cu, hoz_tricore_csfr_read(s, 0xfe2cu) & ~UINT32_C(0x8000));
}

static inline void hoz_tricore_enable(hoz_state *s) {
    hoz_tricore_csfr_write(s, 0xfe2cu, hoz_tricore_csfr_read(s, 0xfe2cu) | UINT32_C(0x8000));
}

static inline uint32_t hoz_tricore_disable_save(hoz_state *s) {
    const uint32_t icr = hoz_tricore_csfr_read(s, 0xfe2cu);
    hoz_tricore_csfr_write(s, 0xfe2cu, icr & ~UINT32_C(0x8000));
    return (icr >> 15) & 1u;
}

static inline void hoz_tricore_restore_ie(hoz_state *s, uint32_t val) {
    const uint32_t icr = hoz_tricore_csfr_read(s, 0xfe2cu);
    hoz_tricore_csfr_write(s, 0xfe2cu, (icr & ~UINT32_C(0x8000)) | ((val & 1u) << 15));
}

static inline void hoz_tricore_trap(hoz_state *s, uint32_t id) {
    ++s->trap_count;
    s->last_trap = id;
}

static inline unsigned hoz_ppc_spr_index(uint32_t raw_spr) {
    return (unsigned)(((raw_spr & 0x1fu) << 5) | ((raw_spr >> 5) & 0x1fu));
}

static inline uint32_t hoz_ppc_mfspr_raw(hoz_state *s, uint32_t raw_spr) {
    return s->ppc_spr[hoz_ppc_spr_index(raw_spr)];
}

static inline void hoz_ppc_mtspr_raw(hoz_state *s, uint32_t raw_spr, uint32_t val) {
    s->ppc_spr[hoz_ppc_spr_index(raw_spr)] = val;
}

static inline uint32_t hoz_arm_mrc(hoz_state *s, uint32_t key) {
    for (unsigned i = 0; i < s->arm_cp15_count; ++i) {
        if (s->arm_cp15_id[i] == key) return s->arm_cp15_val[i];
    }
    return 0u;
}

static inline void hoz_arm_mcr(hoz_state *s, uint32_t key, uint32_t val) {
    for (unsigned i = 0; i < s->arm_cp15_count; ++i) {
        if (s->arm_cp15_id[i] == key) { s->arm_cp15_val[i] = val; return; }
    }
    if (s->arm_cp15_count < 32u) {
        s->arm_cp15_id[s->arm_cp15_count] = key;
        s->arm_cp15_val[s->arm_cp15_count] = val;
        ++s->arm_cp15_count;
    }
}

static inline uint64_t hoz_arm_rev16(uint32_t x) {
    return (uint64_t)(((x & UINT32_C(0x00ff00ff)) << 8) | ((x & UINT32_C(0xff00ff00)) >> 8));
}

static inline uint64_t hoz_arm_revsh(uint32_t x) {
    const uint32_t swapped = ((x & 0xffu) << 8) | ((x >> 8) & 0xffu);
    return (uint64_t)(uint32_t)hoz_sign_extend(swapped, 16u);
}

static inline uint64_t hoz_dvstep(uint64_t state, uint32_t divisor, bool is_signed) {
    uint32_t remainder = (uint32_t)(state >> 32), quotient = (uint32_t)state;
    const bool negative = (remainder >> 31) != 0;
    const bool q_negative = is_signed && (negative != ((divisor >> 31) != 0));
    const uint32_t addend = q_negative ? divisor : 0u - divisor;
    for (unsigned i = 0; i < 8; ++i) {
        remainder = (remainder << 1) | (quotient >> 31);
        quotient <<= 1;
        const uint32_t trial = remainder + addend;
        const bool accept = is_signed ? ((trial >> 31) != 0) == negative : remainder >= divisor;
        if (accept) remainder = trial;
        quotient |= accept != q_negative;
    }
    return hoz_pack32(remainder, quotient);
}

static inline uint64_t hoz_tricore_dvstep(uint64_t state, uint32_t divisor) {
    return hoz_dvstep(state, divisor, true);
}

static inline uint64_t hoz_tricore_dvstep_unsigned(uint64_t state, uint32_t divisor) {
    return hoz_dvstep(state, divisor, false);
}

static inline uint64_t hoz_tricore_dvadj(uint64_t state, uint32_t divisor) {
    const uint32_t remainder = (uint32_t)(state >> 32), quotient = (uint32_t)state;
    const bool negative = (remainder >> 31) != 0;
    const bool q_negative = negative != ((divisor >> 31) != 0);
    const bool equal = negative && remainder == divisor;
    const bool opposite = negative && remainder == 0u - divisor;
    return hoz_pack32(equal || opposite ? 0u : remainder, quotient + ((q_negative && !opposite) || equal));
}

static inline hoz_u128 hoz_signed_pair(uint64_t value) {
    const hoz_u128 pair = {value, (value >> 63) ? UINT64_MAX : 0};
    return pair;
}

static inline hoz_u128 hoz_pair_add(hoz_u128 a, hoz_u128 b) {
    const uint64_t low = a.lo + b.lo;
    const hoz_u128 result = {low, a.hi + b.hi + (low < a.lo)};
    return result;
}

static inline hoz_u128 hoz_pair_negate(hoz_u128 value) {
    const hoz_u128 result = {0u - value.lo, ~value.hi + (value.lo == 0)};
    return result;
}

static inline hoz_u128 hoz_pair_scale(hoz_u128 value, int shift) {
    if (shift > 0) {
        const unsigned n = (unsigned)shift;
        const hoz_u128 result = {value.lo << n, (value.hi << n) | (value.lo >> (64 - n))};
        return result;
    }
    if (shift < 0) {
        const unsigned n = (unsigned)-shift;
        const hoz_u128 result = {(value.lo >> n) | (value.hi << (64 - n)), hoz_ashr64(value.hi, n)};
        return result;
    }
    return value;
}

static inline hoz_u128 hoz_q_operation(uint32_t a, uint32_t b, uint32_t shift, uint64_t form,
                                       uint64_t accumulator, uint64_t operation) {
    const unsigned lane = (unsigned)(form & 0x1fu);
    const bool pair = lane >= 0x18u, rounded = lane == 6u || lane == 7u;
    const int64_t ah = hoz_sign_extend(a >> 16, 16), al = hoz_sign_extend(a, 16);
    const int64_t bh = hoz_sign_extend(b >> 16, 16), bl = hoz_sign_extend(b, 16);
    const int64_t aw = hoz_sign_extend(a, 32), bw = hoz_sign_extend(b, 32);
    int64_t x, y;
    int scale;
    bool halfword = false;
    switch (lane) {
    case 0: x = aw; y = bh; scale = -16; break;
    case 1: x = aw; y = bl; scale = -16; break;
    case 2: x = aw; y = bw; scale = -32; break;
    case 4: case 6: x = ah; y = bh; scale = 0; halfword = true; break;
    case 5: case 7: x = al; y = bl; scale = 0; halfword = true; break;
    case 0x18: x = aw; y = bh; scale = 0; break;
    case 0x19: x = aw; y = bl; scale = 0; break;
    case 0x1b: x = aw; y = bw; scale = 0; break;
    case 0x1c: x = ah; y = bh; scale = 16; halfword = true; break;
    case 0x1d: x = al; y = bl; scale = 16; halfword = true; break;
    default: return hoz_u128_zero();
    }
    shift &= 3u;
    hoz_u128 value;
    if (halfword && x == -32768 && y == -32768 && shift == 1u) {
        value = hoz_pair_scale(hoz_signed_pair(INT32_MAX), scale);
    } else {
        value = hoz_pair_scale(hoz_signed_pair((uint64_t)(x * y)), (int)shift + scale);
    }
    if (operation != 0) {
        const hoz_u128 acc = hoz_signed_pair(pair ? accumulator : (uint64_t)hoz_sign_extend(accumulator, 32));
        value = hoz_pair_add(acc, operation == 1 ? value : hoz_pair_negate(value));
    }
    if (rounded) {
        value = hoz_pair_add(value, hoz_u128_from_u64(0x8000u));
    }
    const unsigned sign = pair ? 63u : 31u;
    const bool negative = (value.hi >> 63) != 0;
    const uint64_t sign_extension = (value.lo >> sign) & 1u ? UINT64_MAX : 0;
    const bool overflow = value.hi != sign_extension ||
        (!pair && (value.lo >> 32) != (sign_extension >> 32));
    const bool advanced = (((value.lo >> sign) ^ (value.lo >> (sign - 1))) & 1u) != 0;
    const uint64_t flags = ((uint64_t)advanced << 1) | overflow;
    uint64_t data = value.lo;
    if ((form & 0x20u) && overflow) {
        const uint64_t boundary = UINT64_C(1) << sign;
        data = negative ? boundary : boundary - 1;
    }
    if (rounded) data &= ~UINT64_C(0xffff);
    const hoz_u128 result = {pair ? data : hoz_pack32((uint32_t)flags, (uint32_t)data), flags};
    return result;
}

static inline uint64_t hoz_tricore_q_result(uint32_t a, uint32_t b, uint32_t shift, uint64_t form,
                                            uint64_t acc, uint64_t op) {
    return hoz_q_operation(a, b, shift, form, acc, op).lo;
}

static inline uint64_t hoz_tricore_q_status(uint32_t a, uint32_t b, uint32_t shift, uint64_t form,
                                            uint64_t acc, uint64_t op) {
    return hoz_q_operation(a, b, shift, form, acc, op).hi;
}

static inline void hoz_tricore_context(hoz_state *s, unsigned upper, bool save, const unsigned slots[16]) {
    unsigned depth = s->context_depth[upper];
    if (save) {
        if (depth >= HOZ_MAX_DEPTH) {
            s->failed = true;
            return;
        }
        for (unsigned i = 0; i < 16; ++i) s->context[upper][depth][i] = s->registers[slots[i]];
        s->context_depth[upper] = depth + 1;
    } else if (depth != 0) {
        s->context_depth[upper] = --depth;
        for (unsigned i = 0; i < 16; ++i) s->registers[slots[i]] = s->context[upper][depth][i];
    }
}

enum hoz_float_op {
    HOZ_FLOAT_ABS, HOZ_FLOAT_SQRT, HOZ_FLOAT_CEIL, HOZ_FLOAT_FLOOR,
    HOZ_FLOAT_ROUND, HOZ_FLOAT_ROUND_AWAY, HOZ_FLOAT_NAN, HOZ_FLOAT_FLOAT2FLOAT
};

static inline double hoz_round_even(double value) {
    double integral = trunc(value);
    const double fraction = fabs(value - integral);
    if (fraction > 0.5 || (fraction == 0.5 && fmod(integral, 2.0) != 0.0)) {
        integral += copysign(1.0, value);
    }
    return integral;
}

static inline double hoz_float_value(uint64_t bits, unsigned bytes) {
    return bytes == 4 ? (double)hoz_f32_from_bits(bits) : hoz_f64_from_bits(bits);
}

static inline uint64_t hoz_float_unary(uint64_t bits, unsigned src, unsigned dst, enum hoz_float_op op) {
    if (op == HOZ_FLOAT_ABS) {
        return bits & (src == 4 ? UINT64_C(0x7fffffff) : UINT64_C(0x7fffffffffffffff));
    }
    const double value = hoz_float_value(bits, src);
    double result;
    switch (op) {
    case HOZ_FLOAT_NAN: return isnan(value) != 0;
    case HOZ_FLOAT_SQRT:
        if (src == 4) return hoz_f32_to_bits(sqrtf(hoz_f32_from_bits(bits)));
        result = sqrt(value);
        break;
    case HOZ_FLOAT_CEIL: result = ceil(value); break;
    case HOZ_FLOAT_FLOOR: result = floor(value); break;
    case HOZ_FLOAT_ROUND: result = hoz_round_even(value); break;
    case HOZ_FLOAT_ROUND_AWAY: result = round(value); break;
    case HOZ_FLOAT_FLOAT2FLOAT:
        if (src == dst) return bits;
        result = value;
        break;
    default: return 0;
    }
    return dst == 4 ? hoz_f32_to_bits((float)result) : hoz_f64_to_bits(result);
}

static inline uint64_t hoz_float_to_int(uint64_t bits, unsigned src, bool is_unsigned) {
    const double value = hoz_float_value(bits, src);
    if (isnan(value)) return 0;
    if (is_unsigned) {
        if (value <= 0.0) return 0;
        if (value >= 0x1p64) return UINT64_MAX;
        return (uint64_t)value;
    }
    if (value <= -0x1p63) return (uint64_t)INT64_MIN;
    if (value >= 0x1p63) return (uint64_t)INT64_MAX;
    return (uint64_t)(int64_t)value;
}

static inline uint64_t hoz_float_to_word(uint64_t bits, unsigned src, bool is_unsigned) {
    const double value = hoz_float_value(bits, src);
    if (isnan(value)) return 0;
    if (is_unsigned) {
        if (value <= 0.0) return 0;
        if (value >= UINT32_MAX) return UINT32_MAX;
        return (uint32_t)value;
    }
    if (value <= INT32_MIN) return (uint32_t)INT32_MIN;
    if (value >= INT32_MAX) return INT32_MAX;
    return (uint32_t)(int32_t)value;
}

static inline uint64_t hoz_rh850_fma(uint32_t a, uint32_t b, uint32_t c) {
    return hoz_f32_to_bits(fmaf(hoz_f32_from_bits(a), hoz_f32_from_bits(b), hoz_f32_from_bits(c)));
}

static inline double hoz_rh850_float_value(uint64_t bits, unsigned bytes, uint32_t fpsr) {
    if (fpsr & (1u << 17)) {
        if (bytes == 4 && fpclassify(hoz_f32_from_bits(bits)) == FP_SUBNORMAL) return 0.0;
        if (bytes == 8 && fpclassify(hoz_f64_from_bits(bits)) == FP_SUBNORMAL) return 0.0;
    }
    return hoz_float_value(bits, bytes);
}

static inline uint64_t hoz_rh850_float_to_word(uint64_t bits, uint32_t fpsr, uint64_t original, unsigned bytes) {
    const double rounded = trunc(hoz_rh850_float_value(bits, bytes, fpsr));
    const bool valid = rounded >= INT32_MIN && rounded <= INT32_MAX;
    int32_t word;
    if (valid) word = (int32_t)rounded;
    else word = rounded > INT32_MAX ? INT32_MAX : INT32_MIN;
    const uint32_t sticky = valid ? (rounded != hoz_rh850_float_value(original, bytes, fpsr)) : 1u << 4;
    return hoz_pack32(fpsr | sticky, (uint32_t)word);
}

static inline uint64_t hoz_rh850_float_to_uword(uint64_t bits, uint32_t fpsr, uint64_t original, unsigned bytes) {
    const double rounded = trunc(hoz_rh850_float_value(bits, bytes, fpsr));
    const bool valid = rounded >= 0.0 && rounded <= UINT32_MAX;
    const uint32_t word = valid ? (uint32_t)rounded : rounded > UINT32_MAX ? UINT32_MAX : 0u;
    const uint32_t sticky = valid ? (rounded != hoz_rh850_float_value(original, bytes, fpsr)) : 1u << 4;
    return hoz_pack32(fpsr | sticky, word);
}

static inline uint64_t hoz_tricore_float_compare(uint32_t psw, uint32_t a, uint32_t b) {
    const uint32_t sign = UINT32_C(0x80000000), inf = UINT32_C(0x7f800000), quiet = UINT32_C(0x7fc00000);
    const uint32_t ma = a & ~sign, mb = b & ~sign;
    const bool nan = ma > inf || mb > inf;
    const bool invalid = (ma > inf && ma < quiet) || (mb > inf && mb < quiet);
    const uint32_t status = (psw & ~sign) | (invalid ? UINT32_C(0xc0000000) : 0u);
    const uint32_t denormals = ((ma != 0u && ma < UINT32_C(0x00800000)) ? 16u : 0u)
                             | ((mb != 0u && mb < UINT32_C(0x00800000)) ? 32u : 0u);
    uint32_t relation;
    if (nan) relation = 8u;
    else if (a == b || (ma == 0u && mb == 0u)) relation = 2u;
    else if ((a ^ b) >= sign) relation = (a & sign) != 0u ? 1u : 4u;
    else if ((a < b) != ((a & sign) != 0u)) relation = 1u;
    else relation = 4u;
    return hoz_pack32(status, relation | denormals);
}

enum hoz_rounding { HOZ_NEAREST, HOZ_UP, HOZ_DOWN, HOZ_ZERO };

static inline uint32_t hoz_shift_jam32(uint32_t value, unsigned shift) {
    if (shift == 0u) return value;
    if (shift >= 32u) return value != 0u;
    return (value >> shift) | ((value << (32u - shift)) != 0u);
}

static inline uint64_t hoz_tricore_float_sum(uint32_t psw, uint32_t a, uint32_t b, bool subtract) {
    const uint32_t sign = 0x80000000u, inf = 0x7f800000u, nan = 0x7fc00000u;
    const uint32_t hidden = 0x00800000u, fraction = hidden - 1u;
    const uint32_t invalid = 1u << 30, overflow = 1u << 29, underflow = 1u << 27, inexact = 1u << 26;
    const unsigned rounding = (psw >> 24) & 3u;
    uint32_t abs_a = a & ~sign, abs_b = b & ~sign;
    uint32_t flags = 0u, result;
    if (abs_a > inf || abs_b > inf) {
        flags = ((abs_a > inf && abs_a < nan) || (abs_b > inf && abs_b < nan)) ? invalid : 0u;
        result = nan;
    } else {
        if (subtract) b ^= sign;
        if (abs_a == inf || abs_b == inf) {
            if (abs_a == abs_b && ((a ^ b) & sign) != 0u) {
                result = nan | 1u;
                flags = invalid;
            } else result = abs_a == inf ? a : b;
        } else if (abs_a < hidden && abs_b < hidden) {
            result = ((a ^ b) & sign) == 0u ? a & sign : rounding == HOZ_DOWN ? sign : 0u;
        } else {
            if (abs_a < abs_b) {
                const uint32_t temp = a;
                a = b;
                b = temp;
                abs_b = abs_a;
                abs_a = a & ~sign;
            }
            unsigned exponent = abs_a >> 23;
            uint32_t significand = ((abs_a & fraction) | hidden) << 3;
            const uint32_t smaller = abs_b < hidden ? 0u :
                hoz_shift_jam32(((abs_b & fraction) | hidden) << 3, exponent - (abs_b >> 23));
            const bool same_sign = ((a ^ b) & sign) == 0u;
            significand = same_sign ? significand + smaller : significand - smaller;
            if (significand == 0u) {
                result = rounding == HOZ_DOWN ? sign : 0u;
            } else {
                if (significand >= (hidden << 4)) {
                    significand = hoz_shift_jam32(significand, 1u);
                    ++exponent;
                }
                while (significand < (hidden << 3) && exponent > 1u) {
                    significand <<= 1;
                    --exponent;
                }
                const uint32_t remainder = significand & 7u;
                uint32_t mantissa = significand >> 3;
                const bool raises = (rounding == HOZ_UP && (a & sign) == 0u) ||
                                    (rounding == HOZ_DOWN && (a & sign) != 0u);
                if (remainder != 0u) {
                    flags = inexact;
                    const bool nearest = rounding == HOZ_NEAREST &&
                        (remainder > 4u || (remainder == 4u && (mantissa & 1u) != 0u));
                    if ((nearest || raises) && ++mantissa == (hidden << 1)) {
                        mantissa >>= 1;
                        ++exponent;
                    }
                }
                if (exponent >= 255u) {
                    result = rounding == HOZ_NEAREST || raises ? inf : inf - 1u;
                    flags = overflow | inexact;
                } else if (mantissa < hidden) {
                    result = 0u;
                    flags = underflow | inexact;
                } else result = (exponent << 23) | (mantissa & fraction);
                result |= a & sign;
            }
        }
    }
    return hoz_pack32((psw & ~sign) | flags | (flags != 0u ? sign : 0u), result);
}

enum hoz_tricore_conversion {
    HOZ_TRICORE_FTOI, HOZ_TRICORE_FTOIZ, HOZ_TRICORE_FTOU, HOZ_TRICORE_FTOUZ,
    HOZ_TRICORE_ITOF, HOZ_TRICORE_UTOF
};

enum hoz_tricore_product { HOZ_TRICORE_FMUL, HOZ_TRICORE_FDIV, HOZ_TRICORE_FMADD, HOZ_TRICORE_FMSUB };

/* A finite operand is significand times 2^exponent with a separate sign. */
struct hoz_tricore_finite {
    uint64_t significand;
    int exponent;
    bool negative;
};

static inline struct hoz_tricore_finite hoz_tricore_decode_finite(uint32_t word) {
    const unsigned exponent = (word >> 23) & 255u;
    const struct hoz_tricore_finite value = {
        exponent != 0u ? (word & 0x7fffffu) | 0x800000u : 0u,
        (int)exponent - 150, (word >> 31) != 0u
    };
    return value;
}

static inline unsigned hoz_tricore_top64(uint64_t value) {
    const uint32_t high = (uint32_t)(value >> 32);
    return high ? 63u - (unsigned)hoz_clz32(high) : 31u - (unsigned)hoz_clz32((uint32_t)value);
}

static inline uint64_t hoz_tricore_align(struct hoz_tricore_finite value, int exponent) {
    const int shift = value.exponent - exponent;
    if (shift >= 0) return value.significand << (unsigned)shift;
    const unsigned right = (unsigned)-shift;
    if (right >= 64u) return value.significand != 0u;
    return (value.significand >> right) | ((value.significand << (64u - right)) != 0u);
}

static inline struct hoz_tricore_finite hoz_tricore_add_product(struct hoz_tricore_finite a,
                                                                struct hoz_tricore_finite b,
                                                                unsigned rounding) {
    if (a.significand == 0u && b.significand == 0u) {
        if (a.negative != b.negative) a.negative = rounding == HOZ_DOWN;
        return a;
    }
    if (a.significand == 0u) return b;
    if (b.significand == 0u) return a;
    const int top_a = a.exponent + (int)hoz_tricore_top64(a.significand);
    const int top_b = b.exponent + (int)hoz_tricore_top64(b.significand);
    /* At most 48 bits per term. Close operands cancel exactly. Distant
       operands leave the round bit and a sticky bit before encoding. */
    const int exponent = (top_a > top_b ? top_a : top_b) - 60;
    const uint64_t lhs = hoz_tricore_align(a, exponent), rhs = hoz_tricore_align(b, exponent);
    const bool equal_signs = a.negative == b.negative;
    const struct hoz_tricore_finite sum = {
        equal_signs ? lhs + rhs : lhs >= rhs ? lhs - rhs : rhs - lhs,
        exponent,
        equal_signs || lhs > rhs ? a.negative : lhs == rhs ? rounding == HOZ_DOWN : b.negative
    };
    return sum;
}

static inline uint32_t hoz_tricore_encode_product(struct hoz_tricore_finite value, unsigned rounding,
                                                  uint32_t *flags) {
    const uint32_t sign = value.negative ? 0x80000000u : 0u;
    if (value.significand == 0u) return sign;
    int exponent = (int)hoz_tricore_top64(value.significand) + value.exponent - 23;
    if (exponent < -149) exponent = -149;
    const int shift = exponent - value.exponent;
    uint64_t mantissa;
    uint64_t discarded = 0u, half = 1u;
    if (shift <= 0) mantissa = value.significand << (unsigned)-shift;
    else if (shift >= 64) {
        mantissa = 0u;
        discarded = value.significand;
        half = shift == 64 ? UINT64_C(1) << 63 : UINT64_MAX;
    } else {
        mantissa = value.significand >> (unsigned)shift;
        half = UINT64_C(1) << (unsigned)(shift - 1);
        discarded = value.significand & (half * 2u - 1u);
    }
    const bool raises = (rounding == HOZ_UP && !value.negative) || (rounding == HOZ_DOWN && value.negative);
    if (discarded != 0u && (raises || (rounding == HOZ_NEAREST &&
        (discarded > half || (discarded == half && (mantissa & 1u) != 0u))))) ++mantissa;
    if (mantissa >= 0x1000000u) { mantissa >>= 1; ++exponent; }
    if (exponent > 104) {
        *flags = (1u << 29) | (1u << 26);
        return sign | (rounding == HOZ_NEAREST || raises ? 0x7f800000u : 0x7f7fffffu);
    }
    if (mantissa < 0x800000u) {
        *flags = (1u << 27) | (1u << 26);
        return sign;
    }
    if (discarded != 0u) *flags = 1u << 26;
    return sign | ((uint32_t)(exponent + 150) << 23) | ((uint32_t)mantissa & 0x7fffffu);
}

static inline uint64_t hoz_tricore_float_product(uint32_t psw, uint32_t a, uint32_t b, uint32_t c,
                                                  enum hoz_tricore_product op) {
    const uint32_t sign_bit = 0x80000000u, inf = 0x7f800000u, nan = 0x7fc00000u, invalid = 1u << 30;
    const unsigned rounding = (psw >> 24) & 3u;
    const bool fused = op == HOZ_TRICORE_FMADD || op == HOZ_TRICORE_FMSUB;
    uint32_t inputs[3] = {a, b, c};
    unsigned input_count = fused ? 3u : 2u;
    uint32_t flags = 0u, result = 0u;
    bool has_nan = false;
    for (unsigned i = 0; i < input_count; ++i) {
        const uint32_t magnitude = inputs[i] & ~sign_bit;
        if (magnitude > inf) { has_nan = true; if (magnitude < nan) flags = invalid; }
        if (magnitude < 0x800000u) inputs[i] &= sign_bit;
    }
    if (has_nan) return hoz_pack32((psw & ~sign_bit) | flags | (flags ? sign_bit : 0u), nan);
    const uint32_t left = inputs[fused ? 1 : 0], right = inputs[fused ? 2 : 1];
    const uint32_t abs_left = left & ~sign_bit, abs_right = right & ~sign_bit;
    const uint32_t sign = ((left ^ right) & sign_bit) ^ (op == HOZ_TRICORE_FMSUB ? sign_bit : 0u);
    if (op == HOZ_TRICORE_FDIV) {
        if ((abs_left == 0u && abs_right == 0u) || (abs_left == inf && abs_right == inf)) {
            result = nan | 8u;
            flags = invalid;
        } else if (abs_left == inf) result = sign | inf;
        else if (abs_right == 0u) { result = sign | inf; flags = 1u << 28; }
        else if (abs_left == 0u || abs_right == inf) result = sign;
        else {
            const struct hoz_tricore_finite x = hoz_tricore_decode_finite(left), y = hoz_tricore_decode_finite(right);
            const uint64_t numerator = x.significand << 36;
            const struct hoz_tricore_finite quotient = {
                (numerator / y.significand) | (numerator % y.significand != 0u), x.exponent - y.exponent - 36, sign != 0u
            };
            result = hoz_tricore_encode_product(quotient, rounding, &flags);
        }
    } else if ((abs_left == inf && abs_right == 0u) || (abs_right == inf && abs_left == 0u)) {
        result = nan | 2u;
        flags = invalid;
    } else if (abs_left == inf || abs_right == inf) {
        result = sign | inf;
        if (fused && (inputs[0] & ~sign_bit) == inf && (inputs[0] & sign_bit) != sign) {
            result = nan | 1u;
            flags = invalid;
        }
    } else if (fused && (inputs[0] & ~sign_bit) == inf) result = inputs[0];
    else {
        const struct hoz_tricore_finite x = hoz_tricore_decode_finite(left), y = hoz_tricore_decode_finite(right);
        struct hoz_tricore_finite product = {x.significand * y.significand, x.exponent + y.exponent, sign != 0u};
        if (fused) product = hoz_tricore_add_product(product, hoz_tricore_decode_finite(inputs[0]), rounding);
        result = hoz_tricore_encode_product(product, rounding, &flags);
    }
    return hoz_pack32((psw & ~sign_bit) | flags | (flags ? sign_bit : 0u), result);
}

static inline uint64_t hoz_tricore_convert(uint32_t psw, uint32_t a, enum hoz_tricore_conversion op) {
    uint32_t flags = 0, result = 0;
    const uint32_t invalid = 1u << 30, inexact = 1u << 26;
    unsigned rounding = (psw >> 24) & 3u;
    if (op == HOZ_TRICORE_ITOF || op == HOZ_TRICORE_UTOF) {
        const int64_t integer = op == HOZ_TRICORE_ITOF ? hoz_sign_extend(a, 32) : (int64_t)a;
        const bool negative = integer < 0;
        const uint32_t magnitude = (uint32_t)(negative ? -integer : integer);
        if (magnitude != 0) {
            unsigned exponent = 31u - (unsigned)hoz_clz32(magnitude);
            uint32_t significand;
            if (exponent <= 23) {
                significand = magnitude << (23 - exponent);
            } else {
                const unsigned shift = exponent - 23;
                const uint32_t half = 1u << (shift - 1);
                const uint32_t remainder = magnitude & ((1u << shift) - 1);
                significand = magnitude >> shift;
                if (remainder != 0) {
                    flags = inexact;
                    const bool increment = (rounding == HOZ_NEAREST &&
                        (remainder > half || (remainder == half && (significand & 1u)))) ||
                        (rounding == HOZ_UP && !negative) || (rounding == HOZ_DOWN && negative);
                    if (increment && ++significand == 0x1000000u) {
                        significand >>= 1;
                        ++exponent;
                    }
                }
            }
            result = ((uint32_t)negative << 31) | ((exponent + 127u) << 23) | (significand & 0x7fffffu);
        }
    } else {
        if ((a & 0x7fffffffu) < 0x00800000u) a &= 0x80000000u;
        const double value = hoz_f32_from_bits(a);
        const bool is_unsigned = op == HOZ_TRICORE_FTOU || op == HOZ_TRICORE_FTOUZ;
        if (op == HOZ_TRICORE_FTOIZ || op == HOZ_TRICORE_FTOUZ) rounding = HOZ_ZERO;
        const double rounded = rounding == HOZ_UP ? ceil(value) :
            rounding == HOZ_DOWN ? floor(value) :
            rounding == HOZ_ZERO ? trunc(value) : hoz_round_even(value);
        const bool valid = is_unsigned ? value >= 0.0 && rounded <= UINT32_MAX :
            rounded >= INT32_MIN && rounded <= INT32_MAX;
        if (is_unsigned) {
            if (rounded >= UINT32_MAX) result = UINT32_MAX;
            else if (rounded > 0.0) result = (uint32_t)rounded;
        } else {
            if (rounded >= INT32_MAX) result = INT32_MAX;
            else if (rounded <= INT32_MIN) result = (uint32_t)INT32_MIN;
            else if (!isnan(rounded)) result = (uint32_t)(int32_t)rounded;
        }
        flags = !valid ? invalid : rounded != value ? inexact : 0u;
    }
    return hoz_pack32((psw & 0x7fffffffu) | flags | (flags ? 0x80000000u : 0u), result);
}

/* TC1.8 binary64. Two unsigned limbs suffice for the exact 106-bit product. */
typedef struct { uint64_t lo, hi; } hoz_tc_wide;
typedef struct { hoz_tc_wide significand; int exponent; bool negative; } hoz_tc_double_finite;
typedef struct { uint64_t bits; uint32_t status; } hoz_tc_double_result;

enum hoz_tc_double_op {
    HOZ_DADD, HOZ_DSUB, HOZ_DMUL, HOZ_DDIV, HOZ_DMADD, HOZ_DMSUB, HOZ_DCMP,
    HOZ_FTODF, HOZ_DFTOF, HOZ_DFTOI, HOZ_DFTOU, HOZ_ITODF, HOZ_UTODF
};
enum hoz_tc_float_flag {
    HOZ_TC_INEXACT = 1u << 26, HOZ_TC_UNDERFLOW = 1u << 27, HOZ_TC_DIVZERO = 1u << 28,
    HOZ_TC_OVERFLOW = 1u << 29, HOZ_TC_INVALID = 1u << 30
};

#define HOZ_TC_DSIGN UINT64_C(0x8000000000000000)
#define HOZ_TC_DINF  UINT64_C(0x7ff0000000000000)
#define HOZ_TC_DNAN  UINT64_C(0x7ff8000000000000)
#define HOZ_TC_DHID  UINT64_C(0x0010000000000000)

static inline bool hoz_tc_nonzero(hoz_tc_wide v) { return (v.lo | v.hi) != 0u; }

static inline hoz_tc_wide hoz_tc_lshift(hoz_tc_wide v, unsigned shift) {
    if (shift == 0u) return v;
    if (shift < 64u) return (hoz_tc_wide){v.lo << shift, (v.hi << shift) | (v.lo >> (64u - shift))};
    if (shift < 128u) return (hoz_tc_wide){0u, v.lo << (shift - 64u)};
    return (hoz_tc_wide){0u, 0u};
}

static inline hoz_tc_wide hoz_tc_rshift(hoz_tc_wide v, unsigned shift) {
    if (shift == 0u) return v;
    if (shift < 64u) return (hoz_tc_wide){(v.lo >> shift) | (v.hi << (64u - shift)), v.hi >> shift};
    if (shift < 128u) return (hoz_tc_wide){v.hi >> (shift - 64u), 0u};
    return (hoz_tc_wide){0u, 0u};
}

static inline int hoz_tc_top(hoz_tc_wide v) {
    return v.hi != 0u ? 64 + (int)hoz_tricore_top64(v.hi) : (int)hoz_tricore_top64(v.lo);
}

static inline hoz_tc_double_finite hoz_tc_decode_double(uint64_t raw) {
    const unsigned exp = (unsigned)((raw >> 52) & 0x7ffu);
    return (hoz_tc_double_finite){
        {(raw & (HOZ_TC_DHID - 1u)) | (exp != 0u ? HOZ_TC_DHID : 0u), 0u},
        (exp != 0u ? (int)exp : 1) - 1075, (raw & HOZ_TC_DSIGN) != 0u
    };
}

static inline hoz_tc_wide hoz_tc_align(hoz_tc_double_finite term, int exponent) {
    const int shift = term.exponent - exponent;
    if (shift >= 0) return hoz_tc_lshift(term.significand, (unsigned)shift);
    const unsigned right = (unsigned)-shift;
    hoz_tc_wide value = hoz_tc_rshift(term.significand, right);
    value.lo |= right > 128u ? hoz_tc_nonzero(term.significand) :
        hoz_tc_nonzero(hoz_tc_lshift(term.significand, 128u - right));
    return value;
}

static inline hoz_tc_double_finite hoz_tc_add(hoz_tc_double_finite a, hoz_tc_double_finite b,
                                              unsigned rounding) {
    if (!hoz_tc_nonzero(a.significand)) {
        if (hoz_tc_nonzero(b.significand)) return b;
        if (a.negative != b.negative) a.negative = rounding == HOZ_DOWN;
        return a;
    }
    if (!hoz_tc_nonzero(b.significand)) return a;
    const int top_a = a.exponent + hoz_tc_top(a.significand), top_b = b.exponent + hoz_tc_top(b.significand);
    const int exponent = (top_a > top_b ? top_a : top_b) - 120;
    hoz_tc_wide lhs = hoz_tc_align(a, exponent), rhs = hoz_tc_align(b, exponent);
    bool negative = a.negative;
    hoz_tc_wide bits;
    if (a.negative == b.negative) {
        bits.lo = lhs.lo + rhs.lo;
        bits.hi = lhs.hi + rhs.hi + (bits.lo < lhs.lo);
    } else {
        if (lhs.hi < rhs.hi || (lhs.hi == rhs.hi && lhs.lo < rhs.lo)) {
            const hoz_tc_wide temporary = lhs;
            lhs = rhs;
            rhs = temporary;
            negative = b.negative;
        }
        bits.lo = lhs.lo - rhs.lo;
        bits.hi = lhs.hi - rhs.hi - (lhs.lo < rhs.lo);
        if (!hoz_tc_nonzero(bits)) negative = rounding == HOZ_DOWN;
    }
    return (hoz_tc_double_finite){bits, exponent, negative};
}

static inline hoz_tc_double_finite hoz_tc_multiply(hoz_tc_double_finite a, hoz_tc_double_finite b) {
    const uint64_t x = a.significand.lo, y = b.significand.lo;
    const uint64_t low = (uint64_t)(uint32_t)x * (uint32_t)y;
    const uint64_t cross = (x >> 32) * (uint32_t)y + (y >> 32) * (uint32_t)x;
    const uint64_t joined = low + (cross << 32);
    return (hoz_tc_double_finite){
        {joined, (x >> 32) * (y >> 32) + (cross >> 32) + (joined < low)},
        a.exponent + b.exponent, a.negative != b.negative
    };
}

static inline hoz_tc_double_finite hoz_tc_divide(hoz_tc_double_finite a, hoz_tc_double_finite b) {
    const int left = 52 - hoz_tc_top(a.significand), right = 52 - hoz_tc_top(b.significand);
    const uint64_t x = a.significand.lo << left, y = b.significand.lo << right;
    uint64_t remainder = x % y;
    hoz_tc_wide quotient = {x / y, 0u};
    for (unsigned i = 0; i < 72u; ++i) {
        quotient = hoz_tc_lshift(quotient, 1u);
        remainder <<= 1;
        if (remainder >= y) {
            quotient.lo |= 1u;
            remainder -= y;
        }
    }
    quotient.lo |= remainder != 0u;
    return (hoz_tc_double_finite){quotient, a.exponent - b.exponent - left + right - 72,
                                 a.negative != b.negative};
}

static inline uint64_t hoz_tc_encode_double(hoz_tc_double_finite value, unsigned rounding,
                                            unsigned precision, int bias, uint32_t *flags) {
    const uint64_t sign = value.negative ? (precision == 52u ? HOZ_TC_DSIGN : UINT64_C(0x80000000)) : 0u;
    if (!hoz_tc_nonzero(value.significand)) return sign;
    const uint64_t hidden = UINT64_C(1) << precision;
    int exponent = hoz_tc_top(value.significand) + value.exponent - (int)precision;
    const int minimum = 1 - bias - (int)precision;
    if (exponent < minimum) exponent = minimum;
    const int shift = exponent - value.exponent;
    uint64_t mantissa = shift <= 0 ? hoz_tc_lshift(value.significand, (unsigned)-shift).lo :
        hoz_tc_rshift(value.significand, (unsigned)shift).lo;
    const hoz_tc_wide discarded = shift <= 0 ? (hoz_tc_wide){0u, 0u} :
        shift <= 128 ? hoz_tc_lshift(value.significand, 128u - (unsigned)shift) : (hoz_tc_wide){1u, 0u};
    const bool inexact = hoz_tc_nonzero(discarded);
    const bool over_half = discarded.hi > HOZ_TC_DSIGN || (discarded.hi == HOZ_TC_DSIGN && discarded.lo != 0u);
    const bool at_half = discarded.hi == HOZ_TC_DSIGN && discarded.lo == 0u;
    const bool away = rounding == (value.negative ? HOZ_DOWN : HOZ_UP);
    if (inexact && (away || (rounding == HOZ_NEAREST && (over_half || (at_half && (mantissa & 1u)))))) {
        ++mantissa;
    }
    if (mantissa >= (hidden << 1)) { mantissa >>= 1; ++exponent; }
    if (exponent > bias - (int)precision) {
        const uint64_t inf = (uint64_t)(2 * bias + 1) << precision;
        *flags = HOZ_TC_OVERFLOW | HOZ_TC_INEXACT;
        return sign | (rounding == HOZ_NEAREST || away ? inf : inf - 1u);
    }
    if (inexact) *flags = HOZ_TC_INEXACT | (mantissa < hidden ? HOZ_TC_UNDERFLOW : 0u);
    if (mantissa < hidden) return sign | mantissa;
    return sign | ((uint64_t)(exponent + bias + (int)precision) << precision) | (mantissa & (hidden - 1u));
}

static inline bool hoz_tc_signaling_double(uint64_t magnitude) {
    return magnitude > HOZ_TC_DINF && magnitude < HOZ_TC_DNAN;
}

static inline uint64_t hoz_tc_sum_double(uint64_t a, uint64_t b, unsigned rounding, uint32_t *flags) {
    if ((a & ~HOZ_TC_DSIGN) == HOZ_TC_DINF) {
        if ((a ^ b) == HOZ_TC_DSIGN) { *flags = HOZ_TC_INVALID; return HOZ_TC_DNAN | 1u; }
        return a;
    }
    if ((b & ~HOZ_TC_DSIGN) == HOZ_TC_DINF) return b;
    return hoz_tc_encode_double(hoz_tc_add(hoz_tc_decode_double(a), hoz_tc_decode_double(b), rounding),
                                rounding, 52u, 1023, flags);
}

static inline uint64_t hoz_tc_double_math(unsigned op, uint64_t a, uint64_t b, uint64_t c,
                                          unsigned rounding, uint32_t *flags) {
    const bool fused = op == HOZ_DMADD || op == HOZ_DMSUB;
    const uint64_t x = fused ? b : a, y = fused ? c : b;
    const uint64_t abs_x = x & ~HOZ_TC_DSIGN, abs_y = y & ~HOZ_TC_DSIGN, abs_a = a & ~HOZ_TC_DSIGN;
    const bool bad_product = (abs_x == HOZ_TC_DINF && abs_y == 0u) || (abs_y == HOZ_TC_DINF && abs_x == 0u);
    if (abs_x > HOZ_TC_DINF || abs_y > HOZ_TC_DINF || (fused && abs_a > HOZ_TC_DINF)) {
        if (hoz_tc_signaling_double(abs_x) || hoz_tc_signaling_double(abs_y) ||
            (fused && (hoz_tc_signaling_double(abs_a) || bad_product))) *flags = HOZ_TC_INVALID;
        return HOZ_TC_DNAN;
    }
    if (op == HOZ_DADD || op == HOZ_DSUB) {
        return hoz_tc_sum_double(a, b ^ (op == HOZ_DSUB ? HOZ_TC_DSIGN : 0u), rounding, flags);
    }
    const uint64_t sign = ((x ^ y) & HOZ_TC_DSIGN) ^ (op == HOZ_DMSUB ? HOZ_TC_DSIGN : 0u);
    if (op == HOZ_DDIV) {
        if (abs_x == abs_y && (abs_x == 0u || abs_x == HOZ_TC_DINF)) {
            *flags = HOZ_TC_INVALID;
            return HOZ_TC_DNAN | 8u;
        }
        if (abs_x == HOZ_TC_DINF) return sign | HOZ_TC_DINF;
        if (abs_y == 0u) { *flags = HOZ_TC_DIVZERO; return sign | HOZ_TC_DINF; }
        if (abs_x == 0u || abs_y == HOZ_TC_DINF) return sign;
        return hoz_tc_encode_double(hoz_tc_divide(hoz_tc_decode_double(x), hoz_tc_decode_double(y)),
                                    rounding, 52u, 1023, flags);
    }
    if (bad_product) { *flags = HOZ_TC_INVALID; return HOZ_TC_DNAN | 2u; }
    if (abs_x == HOZ_TC_DINF || abs_y == HOZ_TC_DINF) {
        return fused ? hoz_tc_sum_double(sign | HOZ_TC_DINF, a, rounding, flags) : sign | HOZ_TC_DINF;
    }
    if (fused && abs_a == HOZ_TC_DINF) return a;
    hoz_tc_double_finite result = hoz_tc_multiply(hoz_tc_decode_double(x), hoz_tc_decode_double(y));
    result.negative = sign != 0u;
    if (fused) result = hoz_tc_add(result, hoz_tc_decode_double(a), rounding);
    return hoz_tc_encode_double(result, rounding, 52u, 1023, flags);
}

static inline hoz_tc_double_result hoz_tricore_double(unsigned op, uint32_t psw, uint64_t a,
                                                      uint64_t b, uint64_t c) {
    const unsigned rounding = (psw >> 24) & 3u;
    const uint64_t abs_a = a & ~HOZ_TC_DSIGN, abs_b = b & ~HOZ_TC_DSIGN;
    uint32_t flags = 0u;
    uint64_t bits;
    switch (op) {
        case HOZ_DCMP: {
            if (hoz_tc_signaling_double(abs_a) || hoz_tc_signaling_double(abs_b)) flags = HOZ_TC_INVALID;
            if (abs_a > HOZ_TC_DINF || abs_b > HOZ_TC_DINF) bits = 8u;
            else {
                const double x = hoz_f64_from_bits(a), y = hoz_f64_from_bits(b);
                bits = x < y ? 1u : x == y ? 2u : 4u;
            }
            bits |= (abs_a != 0u && abs_a < HOZ_TC_DHID) ? 16u : 0u;
            bits |= (abs_b != 0u && abs_b < HOZ_TC_DHID) ? 32u : 0u;
            break;
        }
        case HOZ_FTODF: {
            const uint32_t word = (uint32_t)a, magnitude = word & 0x7fffffffu;
            if (magnitude > 0x7f800000u) {
                if (magnitude < 0x7fc00000u) flags = HOZ_TC_INVALID;
                bits = ((uint64_t)(word & 0x80000000u) << 32) | HOZ_TC_DINF | (word & 0x1fffffu)
                     | ((uint64_t)((word >> 21) & 3u) << 50);
            } else bits = hoz_f64_to_bits((double)hoz_f32_from_bits(word));
            break;
        }
        case HOZ_DFTOF:
            if (abs_a >= HOZ_TC_DINF) {
                bits = ((a >> 32) & 0x80000000u) | 0x7f800000u;
                if (abs_a > HOZ_TC_DINF) {
                    const uint64_t payload = (a & 0x1fffffu) | (((a >> 50) & 3u) << 21);
                    bits |= payload != 0u ? payload : 0x200000u;
                    if (hoz_tc_signaling_double(abs_a)) flags = HOZ_TC_INVALID;
                }
            } else bits = hoz_tc_encode_double(hoz_tc_decode_double(a), rounding, 23u, 127, &flags);
            break;
        case HOZ_DFTOI: case HOZ_DFTOU: {
            const double value = hoz_f64_from_bits(a);
            const double rounded = rounding == HOZ_UP ? ceil(value) : rounding == HOZ_DOWN ? floor(value) :
                rounding == HOZ_ZERO ? trunc(value) : hoz_round_even(value);
            const double minimum = op == HOZ_DFTOI ? INT32_MIN : 0.0;
            const double maximum = op == HOZ_DFTOI ? INT32_MAX : (double)UINT32_MAX;
            if (isnan(rounded)) { flags = HOZ_TC_INVALID; bits = 0u; }
            else if (rounded < minimum) { flags = HOZ_TC_INVALID; bits = (uint32_t)(int64_t)minimum; }
            else if (rounded > maximum) { flags = HOZ_TC_INVALID; bits = (uint32_t)maximum; }
            else {
                bits = (uint32_t)(int64_t)rounded;
                if (rounded != value) flags = HOZ_TC_INEXACT;
            }
            break;
        }
        case HOZ_ITODF: bits = hoz_f64_to_bits((double)hoz_sign_extend(a, 32u)); break;
        case HOZ_UTODF: bits = hoz_f64_to_bits((double)(uint32_t)a); break;
        default: bits = hoz_tc_double_math(op, a, b, c, rounding, &flags); break;
    }
    return (hoz_tc_double_result){bits, (psw & 0x7fffffffu) | flags | (flags != 0u ? 0x80000000u : 0u)};
}

#undef HOZ_TC_DSIGN
#undef HOZ_TC_DINF
#undef HOZ_TC_DNAN
#undef HOZ_TC_DHID

static inline double hoz_c28x_sin_poly(double z) {
    const double z2 = z * z;
    return z * (1.0 + z2 * (-1.0 / 6.0 + z2 * (1.0 / 120.0 + z2 * (-1.0 / 5040.0
        + z2 * (1.0 / 362880.0 - z2 / 39916800.0)))));
}

static inline double hoz_c28x_cos_poly(double z) {
    const double z2 = z * z;
    return 1.0 + z2 * (-0.5 + z2 * (1.0 / 24.0 + z2 * (-1.0 / 720.0
        + z2 * (1.0 / 40320.0 - z2 / 3628800.0))));
}

static inline uint64_t hoz_c28x_trig_pu(uint64_t x_bits, double phase_shift) {
    const double two_pi = 6.283185307179586476925286766559;
    const double x = (double)hoz_f32_from_bits((uint32_t)x_bits);
    if (!isfinite(x)) return UINT64_C(0x7FC00000);
    const double s = x + phase_shift;
    double whole;
    if (s >= -2147483648.0 && s < 2147483648.0) {
        whole = (double)(int64_t)s;
        if (whole > s) whole -= 1.0;
    } else {
        whole = floor(s);
    }
    double frac = s - whole;
    if (frac >= 1.0) frac -= 1.0;
    else if (frac < 0.0) frac += 1.0;
    double val;
    if (frac < 0.125) val = hoz_c28x_sin_poly(frac * two_pi);
    else if (frac < 0.375) val = hoz_c28x_cos_poly((frac - 0.25) * two_pi);
    else if (frac < 0.625) val = -hoz_c28x_sin_poly((frac - 0.5) * two_pi);
    else if (frac < 0.875) val = -hoz_c28x_cos_poly((frac - 0.75) * two_pi);
    else val = hoz_c28x_sin_poly((frac - 1.0) * two_pi);
    return (uint64_t)hoz_f32_to_bits((float)val);
}

static inline uint64_t hoz_c28x_divf32(uint64_t a_bits, uint64_t b_bits) {
    const float res = hoz_f32_from_bits((uint32_t)a_bits) / hoz_f32_from_bits((uint32_t)b_bits);
    return isnan(res) ? UINT64_C(0x7FC00000) : (uint64_t)hoz_f32_to_bits(res);
}

static inline uint64_t hoz_c28x_sqrtf32(uint64_t a_bits) {
    const float x = hoz_f32_from_bits((uint32_t)a_bits);
    return !(x >= 0.0f) ? UINT64_C(0x7FC00000) : (uint64_t)hoz_f32_to_bits(sqrtf(x));
}

static inline uint64_t hoz_c28x_sinpuf32(uint64_t a_bits) {
    return hoz_c28x_trig_pu(a_bits, 0.0);
}

static inline uint64_t hoz_c28x_cospuf32(uint64_t a_bits) {
    return hoz_c28x_trig_pu(a_bits, 0.25);
}

static inline uint64_t hoz_c28x_atanpuf32(uint64_t a_bits) {
    const double two_pi = 6.283185307179586476925286766559;
    const double half_pi = 1.5707963267948966192313216916398;
    const double pi_over_6 = 0.5235987755982988730771072305466;
    const double sqrt3 = 1.7320508075688772935274463415059;
    const double tan_pi_12 = 0.2679491924311227064725536584941;
    const double x = (double)hoz_f32_from_bits((uint32_t)a_bits);
    if (isnan(x)) return UINT64_C(0x7FC00000);
    const bool neg = x < 0.0;
    const double ax = neg ? -x : x;
    double angle;
    if (isinf(ax)) {
        angle = half_pi;
    } else {
        const bool recip = ax > 1.0;
        const double u = recip ? (1.0 / ax) : ax;
        const bool reduced = u > tan_pi_12;
        const double r = reduced ? ((u * sqrt3 - 1.0) / (sqrt3 + u)) : u;
        const double r2 = r * r;
        double poly = r * (1.0 + r2 * (-1.0 / 3.0 + r2 * (1.0 / 5.0 + r2 * (-1.0 / 7.0
            + r2 * (1.0 / 9.0 + r2 * (-1.0 / 11.0 + r2 * (1.0 / 13.0 - r2 / 15.0)))))));
        if (reduced) poly += pi_over_6;
        angle = recip ? (half_pi - poly) : poly;
    }
    const double turns = (neg ? -angle : angle) / two_pi;
    return (uint64_t)hoz_f32_to_bits((float)turns);
}
#endif
