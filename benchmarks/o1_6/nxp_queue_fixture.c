#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ipc-shm.h"
#include "ipc-queue.h"

static int push(struct ipc_queue *queue, uint8_t value)
{
    uint8_t message[128];
    memset(message, value, queue->elem_size);
    return ipc_queue_push(queue, message);
}

static int write_snapshot(const char *name, const void *ring, size_t length, size_t prefix)
{
    FILE *file = fopen(name, "wb");
    const uint8_t padding[24] = {0};
    if (!file)
        return 1;
    int error = fwrite(padding, 1, prefix, file) != prefix;
    error |= fwrite(ring, 1, length, file) != length;
    error |= fclose(file) != 0;
    return error;
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 1;
    const unsigned long slots = strtoul(argv[1], NULL, 10);
    const unsigned long size = strtoul(argv[2], NULL, 10);
    if (slots < 2 || slots > 15 || size == 0 || size > 128 || size % 8 != 0)
        return 1;

    const size_t length = sizeof(struct ipc_ring) + (slots + 1) * size;
    void *local = calloc(1, length);
    void *remote = calloc(1, length);
    if (!local || !remote)
        return 2;

    uint8_t message[128];
    struct ipc_queue a, b;
    struct ipc_queue_data parameters = {
        .elem_size = (uint8_t)size,
        .elem_num = (uint16_t)slots,
        .queue_type = IPC_SHM_CHANNEL_QUEUE,
        .push_addr = (uintptr_t)local,
        .pop_addr = (uintptr_t)remote,
    };
    if (ipc_queue_init(&a, parameters))
        return 2;
    a.push_ring->sentinel = IPC_QUEUE_INIT_DONE;
    parameters.push_addr = (uintptr_t)remote;
    parameters.pop_addr = (uintptr_t)local;
    if (ipc_queue_init(&b, parameters))
        return 2;
    b.push_ring->sentinel = IPC_QUEUE_INIT_DONE;

    for (unsigned long i = 0; i < slots; i++) {
        if (push(&a, (uint8_t)(0x40 + i)))
            return 3;
    }
    for (unsigned long i = 0; i + 1 < slots; i++) {
        if (ipc_queue_pop(&b, message) || message[0] != (uint8_t)(0x40 + i))
            return 4;
    }
    for (unsigned long i = 0; i + 1 < slots; i++) {
        if (push(&a, (uint8_t)(0x60 + i)))
            return 5;
    }
    if (push(&b, 0x82) || push(&b, 0x83) || ipc_queue_pop(&a, message) || message[0] != 0x82)
        return 6;

    const int status = write_snapshot("local.img", local, ipc_queue_mem_size(&a), 16) ||
                       write_snapshot("remote.img", remote, ipc_queue_mem_size(&b), 24);
    free(local);
    free(remote);
    return status;
}
