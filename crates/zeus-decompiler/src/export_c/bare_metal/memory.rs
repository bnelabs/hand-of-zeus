#![forbid(unsafe_code)]

use super::{Analysis, Architecture, BTreeMap, BTreeSet, Path, Registers};
use std::io::{BufWriter, Write as _};
use std::ops::Range;
use zeus_core::memory::{AddressSpace, Backing};

const IMAGE_BYTE_LIMIT: u64 = 16 * 1024 * 1024;
const ADDRESS_END: u64 = 1 << 32;
const CHUNK: usize = 4095;

pub(super) fn vector_address(address: u64, offset: usize) -> Result<u32, String> {
    address
        .checked_add(offset as u64)
        .and_then(|a| u32::try_from(a).ok())
        .ok_or_else(|| {
            format!("Vector memory range at 0x{address:X} exceeds the 32-bit address space.")
        })
}

pub(super) fn vector_byte_address(
    arch: Architecture,
    address: u64,
    offset: usize,
) -> Result<u32, String> {
    let unit = u64::from(arch.address_unit_bytes().max(1));
    address
        .checked_mul(unit)
        .and_then(|base| base.checked_add(offset as u64))
        .and_then(|a| u32::try_from(a).ok())
        .ok_or_else(|| {
            format!("Vector memory range at 0x{address:X} exceeds the 32-bit address space.")
        })
}

fn add_mapping(
    points: &mut BTreeSet<u64>,
    initialized: &mut Vec<Range<u64>>,
    base: u64,
    size: u64,
    file_size: usize,
) -> Result<(), String> {
    if size == 0 {
        return Ok(());
    }
    let end = base.saturating_add(size);
    if end > ADDRESS_END {
        return Err(format!(
            "Memory interval at 0x{base:X} is outside the 32-bit address space."
        ));
    }
    let data_end = base + size.min(file_size as u64);
    points.extend([base, data_end, end]);
    if data_end > base {
        initialized.push(base..data_end);
    }
    Ok(())
}

fn initialized_ranges(space: &AddressSpace, unit: u64) -> Result<Vec<Range<u64>>, String> {
    let mut points = BTreeSet::new();
    let mut initialized = Vec::new();
    for segment in space.segments() {
        let size = match &segment.backing {
            Backing::File { file_size, .. } | Backing::External { file_size, .. } => *file_size,
            Backing::Overlay(bytes) => bytes.len(),
            Backing::Zero => 0,
        };
        add_mapping(
            &mut points,
            &mut initialized,
            segment.base.saturating_mul(unit),
            segment.size.saturating_mul(unit),
            size,
        )?;
    }
    for bank in space.banks() {
        if bank.active {
            add_mapping(
                &mut points,
                &mut initialized,
                bank.virtual_base.saturating_mul(unit),
                bank.size.saturating_mul(unit),
                bank.file_size,
            )?;
        }
        if !bank.redirects_tricore_data()
            && let Some(base) = bank.linear_base
        {
            add_mapping(
                &mut points,
                &mut initialized,
                base.saturating_mul(unit),
                bank.size.saturating_mul(unit),
                bank.file_size,
            )?;
        }
    }
    let points: Vec<_> = points.into_iter().collect();
    let ranges: Vec<_> = points
        .windows(2)
        .filter(|w| initialized.iter().any(|r| r.contains(&w[0])))
        .map(|w| w[0]..w[1])
        .collect();
    if ranges.iter().map(|r| r.end - r.start).sum::<u64>() > IMAGE_BYTE_LIMIT {
        return Err(format!(
            "Bare-metal C11 export supports up to {} MiB of mapped file bytes.",
            IMAGE_BYTE_LIMIT / 1024 / 1024
        ));
    }
    Ok(ranges)
}

fn out_error(error: std::io::Error) -> String {
    format!("Write hoz_memory.c: {error}")
}

pub(super) fn write_snapshot(
    analysis: &Analysis,
    dir: &Path,
    registers: &Registers,
    reset: &BTreeMap<String, u64>,
) -> Result<usize, String> {
    let unit = u64::from(analysis.layout.architecture.address_unit_bytes().max(1));
    let chunk_bytes = ((CHUNK as u64) / unit).max(1) * unit;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let ranges = initialized_ranges(&space, unit)?;
    let mut out =
        BufWriter::new(std::fs::File::create(dir.join("hoz_memory.c")).map_err(out_error)?);
    writeln!(
        out,
        "#include \"hoz_machine.h\"\n#define HOZ_ADDR_UNIT {unit}u\n"
    )
    .map_err(out_error)?;
    let mut regions = Vec::new();
    let mut data_size = 0;
    for range in ranges {
        let mut address = range.start;
        while address < range.end {
            let size = (range.end - address).min(chunk_bytes) as usize;
            let bytes = space
                .read_virtual(address / unit, size)
                .ok_or_else(|| format!("Cannot snapshot mapped data at 0x{address:X}."))?;
            let id = regions.len();
            // The region size below excludes the C string's trailing terminator.
            // Hex escapes avoid an initializer expression per byte in the compiler.
            writeln!(out, "static const uint8_t image_{id}[] =").map_err(out_error)?;
            for row in bytes.chunks(48) {
                write!(out, "    \"").map_err(out_error)?;
                for byte in row {
                    write!(out, "\\x{byte:02x}").map_err(out_error)?;
                }
                writeln!(out, "\"").map_err(out_error)?;
            }
            writeln!(out, ";").map_err(out_error)?;
            regions.push((address, size));
            data_size += size;
            address += size as u64;
        }
    }
    writeln!(out, "\nstatic uint8_t snapshot(uint32_t address) {{").map_err(out_error)?;
    if regions.is_empty() {
        writeln!(out, "    (void)address;\n    return 0;\n}}").map_err(out_error)?;
    } else {
        writeln!(out, "    static const struct {{ uint32_t base; unsigned size; const uint8_t *bytes; }} regions[] = {{").map_err(out_error)?;
        for (id, (address, size)) in regions.iter().enumerate() {
            writeln!(out, "        {{ 0x{address:X}u, {size}u, image_{id} }},")
                .map_err(out_error)?;
        }
        writeln!(out, "    }};").map_err(out_error)?;
        out.write_all(
            br#"
    unsigned first = 0, last = sizeof(regions) / sizeof(*regions);
    while (first < last) {
        const unsigned mid = first + (last - first) / 2;
        if (address < regions[mid].base) {
            last = mid;
        } else {
            const uint32_t offset = address - regions[mid].base;
            if (offset < regions[mid].size) return regions[mid].bytes[offset];
            first = mid + 1;
        }
    }
    return 0;
}
"#,
        )
        .map_err(out_error)?;
    }
    writeln!(out, "\nstatic uint32_t data_address(uint32_t address) {{").map_err(out_error)?;
    for bank in space
        .banks()
        .iter()
        .filter(|b| b.active && b.redirects_tricore_data())
    {
        let linear = bank.linear_base.expect("OVC destination");
        let base = bank.virtual_base;
        let size = bank.size;
        if size > u64::from(u32::MAX) || linear.saturating_add(size) > ADDRESS_END {
            return Err("OVC destination is outside the 32-bit address space.".into());
        }
        writeln!(out, "    if (address - 0x{base:X}u < 0x{size:X}u) return 0x{linear:X}u + (address - 0x{base:X}u);").map_err(out_error)?;
    }
    writeln!(out, "    return address;\n}}").map_err(out_error)?;

    let tricore = analysis.layout.architecture == Architecture::TriCore;
    writeln!(out, "\nstatic uint32_t mirror_address(uint32_t address) {{").map_err(out_error)?;
    if tricore {
        // Loader-created mirrors use the same bytes. Also allow a raw flash window to be
        // addressed through its other alias when the counterpart is absent.
        for segment in space.segments() {
            let base = segment.base;
            if segment.size == 0
                || segment.size > 0x1000_0000
                || !matches!(base >> 28, 8 | 10)
                || (base + segment.size - 1) >> 28 != base >> 28
            {
                continue;
            }
            let peer = base ^ 0x2000_0000;
            let needs_alias = segment.group == "TriCore Mirror"
                || !space
                    .segments()
                    .iter()
                    .any(|s| s.base < peer + segment.size && peer < s.end());
            if needs_alias
                && (segment.group != "TriCore Mirror" || space.segment_at(peer).is_some())
            {
                let (from, to) = if segment.group == "TriCore Mirror" {
                    (base, peer)
                } else {
                    (peer, base)
                };
                let size = segment.size;
                writeln!(out, "    if (address - 0x{from:X}u < 0x{size:X}u) return 0x{to:X}u + (address - 0x{from:X}u);").map_err(out_error)?;
            }
        }
    }
    writeln!(out, "    return address;\n}}").map_err(out_error)?;

    out.write_all(
        br#"
static uint8_t hoz_sram_init[HOZ_SRAM_SIZE];
static bool hoz_sram_init_ready = false;

static void hoz_ensure_sram_init(void) {
    if (hoz_sram_init_ready) return;
    for (uint32_t off = 0u; off < HOZ_SRAM_SIZE; ++off) {
        hoz_sram_init[off] = snapshot(HOZ_SRAM_BASE + off);
    }
    hoz_sram_init_ready = true;
}

static inline bool hoz_is_flat_sram(uint32_t addr) {
    return addr >= HOZ_SRAM_BASE && (addr - HOZ_SRAM_BASE) < HOZ_SRAM_SIZE;
}

static hoz_mem_cell *find_cell(hoz_state *s, uint32_t address) {
    unsigned index = (address * UINT32_C(2654435761)) >> 16;
    while (s->memory[index].used && s->memory[index].address != address) {
        index = (index + 1u) & (HOZ_MEMORY_SLOTS - 1u);
    }
    return &s->memory[index];
}

void hoz_seed_byte(hoz_state *s, uint32_t address, uint8_t value) {
    if (HOZ_USE_FLAT_SRAM && hoz_is_flat_sram(address)) {
        if (!s->sram_initialized) {
            hoz_ensure_sram_init();
            memcpy(s->sram, hoz_sram_init, HOZ_SRAM_SIZE);
            s->sram_initialized = true;
        }
        const uint32_t off = address - HOZ_SRAM_BASE;
        s->sram[off] = value;
        const uint32_t page = off >> HOZ_SRAM_PAGE_SHIFT;
        s->sram_dirty[page >> 6] |= (UINT64_C(1) << (page & 63u));
        return;
    }
    hoz_mem_cell *cell = find_cell(s, address);
    if (!cell->used) {
        if (s->memory_used >= HOZ_MEMORY_SLOTS / 2u) {
            s->failed = true;
            if (s->fail_reason == 0u) s->fail_reason = 1u;
            return;
        }
        ++s->memory_used;
        cell->used = true;
        cell->address = address;
        if (s->dirty_count < HOZ_DIRTY_TRACK_LIMIT) {
            s->dirty_slots[s->dirty_count++] = (uint16_t)(cell - s->memory);
        } else {
            s->dirty_overflow = true;
        }
    }
    cell->value = value;
}

static uint8_t read_byte(hoz_state *s, uint32_t address) {
    const uint32_t data = data_address(address);
    const uint32_t backing = data == address ? mirror_address(address) : data;
    if (HOZ_USE_FLAT_SRAM && hoz_is_flat_sram(backing)) {
        if (!s->sram_initialized) {
            hoz_ensure_sram_init();
            memcpy(s->sram, hoz_sram_init, HOZ_SRAM_SIZE);
            s->sram_initialized = true;
        }
        return s->sram[backing - HOZ_SRAM_BASE];
    }
    const hoz_mem_cell *cell = find_cell(s, backing);
    if (cell->used) return cell->value;
    return snapshot(data == address ? backing : address);
}

uint8_t hoz_peek_byte(hoz_state *s, uint32_t address) {
    return read_byte(s, address);
}

static hoz_mmio_register *find_mmio(hoz_state *s, uint32_t address) {
    unsigned lo = 0, hi = s->mmio_count;
    while (lo < hi) {
        const unsigned mid = lo + (hi - lo) / 2u;
        if (s->mmio[mid].address < address) lo = mid + 1u;
        else hi = mid;
    }
    return lo < s->mmio_count && s->mmio[lo].address == address ? &s->mmio[lo] : NULL;
}

uint64_t hoz_mem_read(hoz_state *s, uint32_t address, unsigned size) {
    if (size > 8u) {
        s->failed = true;
        return 0;
    }
    hoz_mmio_register *io = find_mmio(s, address);
    if (io != NULL) {
        if (size == 0u || (io->cursor == io->read_count && !io->latched)) {
            s->failed = true;
            return 0;
        }
        const uint64_t value = io->cursor < io->read_count ? io->reads[io->cursor++] : io->value;
        return value & (UINT64_MAX >> (64u - size * 8u));
    }
    if (s->fuzz_mode ? HOZ_IS_MMIO_ADDR(address)
                     : (s->mmio_models != NULL && s->mmio_model_count > 0u)) {
        bool handled = false;
        const uint64_t mval = hoz_mmio_model_read(s, address, size, &handled);
        if (handled) return mval;
    }
    if (s->fuzz_mode && HOZ_IS_MMIO_ADDR(address)) {
        if (address == UINT32_C(0xE000ED00)) return UINT64_C(0x410FC231);
        if (address == UINT32_C(0xE000E010)) return UINT64_C(0x00010007);
        if (address == UINT32_C(0xE000E018)) {
            s->mmio_fallback_ctr = (s->mmio_fallback_ctr + 64u) & UINT32_C(0x00FFFFFF);
            return UINT64_C(0x00FFFFFF) - s->mmio_fallback_ctr;
        }
        if (address == UINT32_C(0xE0001004)) {
            s->mmio_fallback_ctr += 64u;
            return (uint64_t)s->mmio_fallback_ctr;
        }
        const uint64_t mask = (size == 8u) ? UINT64_MAX : ((UINT64_C(1) << (size * 8u)) - 1ULL);
        if (s->mmio_toggle_period > 1u) {
            const uint32_t phase = (s->mmio_fallback_ctr++) % (s->mmio_toggle_period + 2u);
            const uint64_t pulse_val = (phase >= 1u && phase <= s->mmio_toggle_period) ? UINT64_MAX : 0ULL;
            return pulse_val & mask;
        }
        if (s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
            uint64_t fval = 0ULL;
            for (unsigned b = 0u; b < size && s->fuzz_cursor < s->fuzz_len; ++b) {
                const unsigned shift = (HOZ_BIG_ENDIAN ? (size - 1u - b) : b) * 8u;
                fval |= (uint64_t)s->fuzz_buf[s->fuzz_cursor++] << shift;
            }
            return fval & mask;
        }
        const hoz_mem_cell *latched = find_cell(s, address);
        const uint64_t base = latched->used ? latched->value : 0ULL;
        const uint64_t toggle = ((s->mmio_fallback_ctr++ & 1u) != 0u) ? UINT64_MAX : 0ULL;
        return (base ^ toggle) & mask;
    }
    if (s->fuzz_mode && !s->boot_probe && !HOZ_IS_MMIO_ADDR(address)
        && !HOZ_IS_FLASH_ADDR(address) && !HOZ_IS_RAM_ADDR(address)) {
        s->failed = true;
        s->fail_reason = 4u;
        s->fault_kind = 3u;
        s->fault_pc = s->active_bb_pc;
        s->fault_addr = address;
        return 0;
    }
    const uint32_t byte_base = address * HOZ_ADDR_UNIT;
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i) {
        const unsigned shift = (HOZ_BIG_ENDIAN ? size - 1u - i : i) * 8u;
        value |= (uint64_t)read_byte(s, byte_base + i) << shift;
    }
    return value;
}

void hoz_mem_write(hoz_state *s, uint32_t address, uint64_t value, unsigned size) {
    if (size > 8u) {
        s->failed = true;
        return;
    }
    if (s->link_valid) {
        for (unsigned i = 0; i < size; ++i) {
            if (((s->link_address ^ (address + i)) >> 5) == 0u) {
                s->link_valid = false;
                break;
            }
        }
    }
    hoz_mmio_register *io = find_mmio(s, address);
    if (io != NULL) {
        if (size == 0u || s->mmio_written == s->mmio_limit) {
            s->failed = true;
            return;
        }
        value &= UINT64_MAX >> (64u - size * 8u);
        if (io->latched) io->value = value;
        s->mmio_log[s->mmio_written++] = (hoz_mmio_write){address, size, value};
        return;
    }
    if (s->fuzz_mode ? HOZ_IS_MMIO_ADDR(address)
                     : (s->mmio_models != NULL && s->mmio_model_count > 0u)) {
        bool handled = false;
        hoz_mmio_model_write(s, address, value, size, &handled);
        if (handled) return;
    }
    if (s->fuzz_mode) {
        if (HOZ_IS_MMIO_ADDR(address)) {
            const uint32_t periph = address & ~UINT32_C(0xFFF);
            if (address >= UINT32_C(0x20000000)) {
                if (value >= UINT32_C(0x20000000) && value < UINT32_C(0x20100000)) {
                    unsigned slot = 0u;
                    while (slot < s->dma_cand_count && s->dma_cand_periph[slot] != periph) ++slot;
                    if (slot < 8u) {
                        if (slot == s->dma_cand_count) ++s->dma_cand_count;
                        s->dma_cand_periph[slot] = periph;
                        s->dma_cand_addr[slot] = (uint32_t)value;
                        if (s->dma_cand_len[slot] == 0u) s->dma_cand_len[slot] = 64u;
                    }
                } else if (value >= 1u && value <= 4096u) {
                    for (unsigned slot = 0u; slot < s->dma_cand_count; ++slot) {
                        if (s->dma_cand_periph[slot] == periph) {
                            s->dma_cand_len[slot] = (uint32_t)value;
                            break;
                        }
                    }
                } else if ((value & 1u) != 0u && s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
                    for (unsigned slot = 0u; slot < s->dma_cand_count; ++slot) {
                        if (s->dma_cand_periph[slot] == periph && s->dma_cand_addr[slot] != 0u) {
                            const uint32_t dst = s->dma_cand_addr[slot];
                            const uint32_t max_len = s->dma_cand_len[slot];
                            for (uint32_t b = 0u; b < max_len && s->fuzz_cursor < s->fuzz_len; ++b) {
                                hoz_seed_byte(s, dst + b, s->fuzz_buf[s->fuzz_cursor++]);
                            }
                            break;
                        }
                    }
                }
            }
            for (unsigned b = 0u; b < size; ++b) {
                const unsigned shift = (HOZ_BIG_ENDIAN ? size - 1u - b : b) * 8u;
                hoz_seed_byte(s, address + b, (uint8_t)(value >> shift));
            }
            return;
        }
        if (HOZ_IS_FLASH_ADDR(address)) {
            s->failed = true;
            s->fail_reason = 4u;
            s->fault_kind = 1u;
            s->fault_pc = s->active_bb_pc;
            s->fault_addr = address;
            return;
        }
        if (!HOZ_IS_RAM_ADDR(address)) {
            s->failed = true;
            s->fail_reason = 4u;
            s->fault_kind = 2u;
            s->fault_pc = s->active_bb_pc;
            s->fault_addr = address;
            return;
        }
    }
    const uint32_t byte_base = address * HOZ_ADDR_UNIT;
    for (unsigned i = 0; i < size; ++i) {
        const unsigned shift = (HOZ_BIG_ENDIAN ? size - 1u - i : i) * 8u;
        const uint32_t byte_addr = byte_base + i;
        const uint32_t data = data_address(byte_addr);
        const uint32_t backing = data == byte_addr ? mirror_address(data) : data;
        hoz_seed_byte(s, backing, (uint8_t)(value >> shift));
    }
}

static void hoz_apply_reset_regs(hoz_state *s) {
"#,
    )
    .map_err(out_error)?;
    for (register, value) in reset {
        let statement = registers
            .set_reg(register, 8, &format!("0x{value:X}ULL"))
            .expect("known reset register");
        writeln!(out, "    {statement}").map_err(out_error)?;
    }
    writeln!(
        out,
        "}}

void hoz_reset(hoz_state *s, uint32_t steps) {{
    memset(s, 0, sizeof(*s));
    s->steps_left = steps;
    hoz_apply_reset_regs(s);
}}

void hoz_fast_reset(hoz_state *s, uint32_t steps) {{
    if (s->dirty_overflow) {{
        uint8_t saved_cov[65536];
        uint64_t saved_bbs[HOZ_BB_WORDS];
        const bool keep_fuzz = s->fuzz_mode;
        if (keep_fuzz) {{
            memcpy(saved_cov, s->cov_map, sizeof(saved_cov));
            memcpy(saved_bbs, s->bb_seen, sizeof(saved_bbs));
        }}
        hoz_reset(s, steps);
        if (keep_fuzz) {{
            s->fuzz_mode = true;
            memcpy(s->cov_map, saved_cov, sizeof(saved_cov));
            memcpy(s->bb_seen, saved_bbs, sizeof(saved_bbs));
        }}
        return;
    }}
    if (HOZ_USE_FLAT_SRAM && s->sram_initialized) {{
        hoz_ensure_sram_init();
        for (unsigned w = 0u; w < 4u; ++w) {{
            const uint64_t mask = s->sram_dirty[w];
            if (mask == 0ULL) continue;
            for (unsigned bit = 0u; bit < 64u; ++bit) {{
                if ((mask & (UINT64_C(1) << bit)) == 0ULL) continue;
                const unsigned page = w * 64u + bit;
                const uint32_t off = page << HOZ_SRAM_PAGE_SHIFT;
                memcpy(&s->sram[off], &hoz_sram_init[off], 1u << HOZ_SRAM_PAGE_SHIFT);
            }}
            s->sram_dirty[w] = 0ULL;
        }}
    }}
    for (unsigned i = 0; i < s->dirty_count; ++i) {{
        s->memory[s->dirty_slots[i]].used = false;
    }}
    memset(s->registers, 0, sizeof(s->registers));
    s->context_depth[0] = 0;
    s->context_depth[1] = 0;
    s->memory_used = 0;
    s->depth = 0;
    s->steps_left = steps;
    s->steps_executed = 0;
    s->mmio = NULL;
    s->mmio_log = NULL;
    s->mmio_count = 0;
    s->mmio_limit = 0;
    s->mmio_written = 0;
    s->mmio_models = NULL;
    s->mmio_model_count = 0;
    s->fuzz_buf = NULL;
    s->fuzz_len = 0;
    s->fuzz_cursor = 0;
    s->dirty_count = 0;
    s->dirty_overflow = false;
    s->link_address = 0;
    s->link_valid = false;
    s->failed = false;
    s->budget_exhausted = false;
    s->fail_reason = 0;
    s->fault_kind = 0;
    s->fault_pc = 0;
    s->fault_addr = 0;
    s->active_bb_pc = 0;
    s->prev_bb = 0;
    s->mmio_fallback_ctr = 0;
    s->mmio_toggle_period = 0u;
    s->dma_cand_count = 0;
    s->irqs_fired = 0;
    s->irq_vec_idx = 0;
    s->next_irq_step = s->irq_enabled ? s->irq_period : UINT32_MAX;
    s->tricore_csfr_count = 0;
    memset(s->ppc_spr, 0, sizeof(s->ppc_spr));
    s->arm_cp15_count = 0;
    s->trap_count = 0;
    s->last_trap = 0;
    memset(s->hw_clk_written, 0, sizeof(s->hw_clk_written));
    memset(s->nvic_iser, 0, sizeof(s->nvic_iser));
    s->boot_probe = false;
    s->warm_ready = false;
    s->warm_entry = 0u;
    s->boot_top_len = 0u;
    s->boot_trap_mark = 0u;
    hoz_apply_reset_regs(s);
}}"
    )
    .map_err(out_error)?;
    out.flush().map_err(out_error)?;
    Ok(data_size)
}
