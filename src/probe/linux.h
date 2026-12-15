#ifndef WEIR_LINUX_H
#define WEIR_LINUX_H
#include "abi.h"

struct identity {
    __u64 inode;
    __u32 device;
    __u32 pid;
};
struct owner {
    struct identity image;
    __u64 cgroup;
    __u32 outbound;
    __u32 metadata;
};
struct endpoint {
    struct owner owner;
    __u64 cookie;
    __u8 ip[16];
    __u16 local_port, port;
    __u8 protocol, reserved[3];
};
struct counter {
    __u64 down, up;
    __u32 flags, reserved;
};
struct event {
    struct endpoint flow;
    __u32 flags, size;
};
struct execution {
    struct identity image;
    char path[1024];
    char command[256];
};
struct selector {
    __u64 id;
    __u32 device;
    __u32 kind;
};
enum { GLOBAL, EXECUTABLE, CGROUP, SETTINGS };
union policy_row {
    struct weir_policy policy;
    struct weir_config config;
};
#define WEIR_MAX_POLICY 8192
#define WEIR_MAX_FLOWS 65536
#define WEIR_PAYLOAD 2048
#endif
