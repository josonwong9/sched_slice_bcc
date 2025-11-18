#!/bin/python3

from bcc import BPF
import argparse
bpf_text = """
#include <linux/sched.h>

struct cfs_rq_part {
        struct load_weight      load;
        unsigned long           runnable_weight;
        unsigned int            nr_running;
        unsigned int            h_nr_running;
};

struct info_t {
    int pid;
    unsigned int nr_running;
    int on_rq;
    unsigned long sw;   // se weight
    unsigned long qw;   // cfs_rq load.weight
    unsigned long my_q; // se->my_q
    unsigned long cfs_rq; //se->cfs_rq
};

BPF_PERF_OUTPUT(output);
BPF_PERF_OUTPUT(retput);
BPF_ARRAY(task, struct task_struct, 1);
BPF_HASH(target_se, u64);

int kprobe__scheduler_tick(struct pt_regs *ctx)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    if (t->pid == PID) {
        struct sched_entity *pse = t->se.parent;
        u64 key = (u64)pse;
        u64 val = 1;
        target_se.update(&key, &val);
    }

    return 0;
}

static int filter_pass(struct sched_entity *se)
{
    u64 addr = (u64)se;
    u64 *p;
    p = target_se.lookup(&addr);
    if (p == 0)
        return 0;

    return 1;
}


int trace_sched_slice(struct pt_regs *ctx, struct cfs_rq *cfs_rq, struct sched_entity *se)
{
    // // for task se only
    // if (se->my_q != 0)
    //     return 0;
    // void * ta = ((void *)se - offsetof(struct task_struct, se));
    // struct task_struct *t;
    // int key = 0;
    // // task_struct is 9344 bytes which is far larger than 512 stack limit
    // // use BPF map to store big size var
    // t = task.lookup(&key);
    // if (t == NULL)
    //     return 0;
    // // copy target task_struct content to the var in the map
    // bpf_probe_read(t, sizeof(struct task_struct), ta);

    // if (t->pid != PID)
    //     return 0;

    if(!filter_pass(se))
        return 0;

    struct info_t info = {};
    struct cfs_rq_part *q = (struct cfs_rq_part *)se->cfs_rq;

    // info.pid = t->pid;
    info.my_q = (unsigned long)se->my_q;
    info.cfs_rq = (unsigned long)se->cfs_rq;
    info.nr_running = q->nr_running;
    info.on_rq = se->on_rq;
    info.sw = se->load.weight;
    info.qw = q->load.weight;

    output.perf_submit(ctx, &info, sizeof(info));

	return 0;
}

struct slice_t {
    unsigned long slice;
};

int trace_sched_slice_ret(struct pt_regs *ctx)
{
    struct slice_t s;
    u32 pid = bpf_get_current_pid_tgid();

    if (pid != PID)
        return 0;

    s.slice = PT_REGS_RC(ctx);

    retput.perf_submit(ctx, &s, sizeof(s));
    return 0;
}
"""

parser = argparse.ArgumentParser(description='''
            sched slice probe''')
parser.add_argument("pid", type=str, help="specify pid")
args = parser.parse_args()
print('pid=%s' % args.pid)

bpf_text = bpf_text.replace("PID", '%s' % (args.pid));

b = BPF(text=bpf_text)
b.attach_kprobe(event_re="^sched_slice.isra.64$", fn_name="trace_sched_slice")
b.attach_kretprobe(event_re="^sched_slice.isra.64$", fn_name="trace_sched_slice_ret")

def print_info(cpu, data, size):
    info = b["output"].event(data)
    print("pid:{}, cfs_rq->nr_running={}, se->on_rq={}, sw={}, qw={}, my_q={:X}, cfs_rq={:X}".format(info.pid, info.nr_running, info.on_rq, info.sw, info.qw, info.my_q, info.cfs_rq))

def print_slice(cpu, data, size):
    s = b["retput"].event(data)
    print("slice={}".format(s.slice))

b["output"].open_perf_buffer(print_info)
b["retput"].open_perf_buffer(print_slice)
while True:
    try:
        b.perf_buffer_poll()
    except KeyboardInterrupt:
        exit()
