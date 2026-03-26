#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "exec/vaddr.h"
#include "exec/target_page.h"
#include "system/system.h"
#include "system/cpus.h"
#include "system/replay.h"
#include "system/runstate.h"
#include "accel/accel-cpu-ops.h"
#include "gdbstub/enums.h"
#include <unistd.h>
#include <string.h>

#include "libafl/system.h"
#include "libafl/snare_tlb.h"

int libafl_qemu_toggle_hw_breakpoint(vaddr addr, bool set);

void libafl_qemu_init(int argc, char** argv)
{
    // Write to a debug file to bypass any output redirection
    FILE* debug_file = fopen("/tmp/libafl_qemu_init_debug.txt", "w");
    if (debug_file) {
        fprintf(debug_file, "[DEBUG] libafl_qemu_init ENTRY\n");
        fprintf(debug_file, "[DEBUG] libafl_qemu_init called with %d args:\n", argc);
        for (int i = 0; i < argc; i++) {
            fprintf(debug_file, "[DEBUG]   argv[%d] = '%s'\n", i, argv[i]);
        }
        fprintf(debug_file, "[DEBUG] libafl_qemu_init calling qemu_init()\n");
        fclose(debug_file);
    }
    
    // Also try stderr
    const char* msg1 = "[DEBUG] libafl_qemu_init ENTRY\n";
    ssize_t ret = write(2, msg1, strlen(msg1));
    (void)ret;
    
    fprintf(stderr, "[DEBUG] libafl_qemu_init called with %d args:\n", argc);
    fflush(stderr);
    for (int i = 0; i < argc; i++) {
        fprintf(stderr, "[DEBUG]   argv[%d] = '%s'\n", i, argv[i]);
    }
    fflush(stderr);
    
    qemu_init(argc, argv);

    /* Register SNARE TLB permission callbacks for double-fetch detection. */
    snare_tlb_init();

    // Write exit to debug file
    debug_file = fopen("/tmp/libafl_qemu_init_debug.txt", "a");
    if (debug_file) {
        fprintf(debug_file, "[DEBUG] libafl_qemu_init EXIT\n");
        fclose(debug_file);
    }
}

int libafl_qemu_run(void)
{
    if (runstate_check(RUN_STATE_PRELAUNCH) || runstate_check(RUN_STATE_RET)) {
        // we are starting the VM for the first time or resuming from a return to libafl
        // transition to RUN_STATE_RUNNING
        vm_start();
    }

    int status = qemu_main_loop();

    return status;
}

int libafl_qemu_set_hw_breakpoint(vaddr addr)
{
    return libafl_qemu_toggle_hw_breakpoint(addr, true);
}

int libafl_qemu_remove_hw_breakpoint(vaddr addr)
{
    return libafl_qemu_toggle_hw_breakpoint(addr, false);
}

int libafl_qemu_toggle_hw_breakpoint(vaddr addr, bool set)
{
    const int type = GDB_BREAKPOINT_HW;
    const vaddr len = 1;
    const AccelOpsClass* ops = cpus_get_accel();

    CPUState* cs = first_cpu;
    int ret = 0;

    if (!ops->insert_breakpoint) {
        return -ENOSYS;
    }

    // let's add/remove the breakpoint on the first CPU.
    // Both TCG and KVM propagate it to all CPUs internally.
    if (set) {
        ret = ops->insert_breakpoint(cs, type, addr, len);
    } else {
        ret = ops->remove_breakpoint(cs, type, addr, len);
    }
    if (ret != 0) {
        return ret;
    }

    return 0;
}

inline size_t libafl_target_page_size(void) {
    return TARGET_PAGE_SIZE;
}

inline int libafl_target_page_mask(void) {
    return TARGET_PAGE_MASK;
}

int libafl_target_page_offset_mask(void) {
    return ~TARGET_PAGE_MASK;
}
