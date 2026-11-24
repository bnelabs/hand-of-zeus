#include <stdint.h>
#include <stdio.h>

static int normalize_sample(int value) {
    if (value < 0) return 0;
    if (value > 100) return 100;
    return value;
}

static const char *classify_signal(int average) {
    if (average >= 75) return "Strong signal";
    if (average >= 35) return "Moderate signal";
    return "Weak signal";
}

int summarize_readings(const int *samples, unsigned count) {
    int total = 0;
    if (!samples || count == 0) return 0;
    for (unsigned index = 0; index < count; ++index) {
        total += normalize_sample(samples[index]);
    }
    return total / (int)count;
}

static void print_report(const int *samples, unsigned count) {
    int average = summarize_readings(samples, count);
    printf("Signal survey: %s (%d/100)\n", classify_signal(average), average);
}

int main(void) {
    int samples[] = {18, 44, 76, 95, 112};
    print_report(samples, (unsigned)(sizeof samples / sizeof *samples));
    return 0;
}
