double m10_mix_leaf(uint32_t count, double x, float step, uint64_t key);
double m10_mix_entry(float step, uint32_t count, double x, uint64_t key);
uint64_t m10_fp_scratch(uint64_t token, double x, double *out);
void m10_store_void(volatile uint64_t *out, uint64_t value);
volatile uint64_t *m10_store_identity(volatile uint64_t *out, uint64_t value);
