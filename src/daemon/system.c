#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wtsapi32.h>

int64_t weir_idle_seconds(void) {
    WTS_SESSION_INFOW *sessions = NULL;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) return -1;
    int64_t result = -1;
    for (DWORD i = 0; i < count; ++i) {
        if (!sessions[i].SessionId || sessions[i].State != WTSActive) continue;
        LPWSTR data = NULL;
        DWORD size = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[i].SessionId, WTSSessionInfo, &data, &size)) continue;
        const WTSINFOW *info = (const WTSINFOW *)data;
        if (size >= sizeof(*info) && info->LastInputTime.QuadPart > 0 && info->CurrentTime.QuadPart >= info->LastInputTime.QuadPart) {
            int64_t idle = (info->CurrentTime.QuadPart - info->LastInputTime.QuadPart) / 10000000;
            if (result < 0 || idle < result) result = idle;
        }
        WTSFreeMemory(data);
    }
    WTSFreeMemory(sessions);
    return result;
}

int weir_resolvers(uint8_t *out, unsigned capacity) {
    ULONG size = 16384;
    IP_ADAPTER_ADDRESSES *adapters = NULL;
    DWORD status = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 3 && status == ERROR_BUFFER_OVERFLOW; ++i) {
        free(adapters);
        if (size > 4 * 1024 * 1024) return -1;
        adapters = malloc(size);
        if (!adapters) return -1;
        status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST, NULL, adapters, &size);
    }
    if (status) {
        free(adapters);
        return -1;
    }
    unsigned length = 0;
    for (IP_ADAPTER_ADDRESSES *a = adapters; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress; d && length + 16 <= capacity; d = d->Next) {
            struct sockaddr *sa = d->Address.lpSockaddr;
            if (!sa) continue;
            if (sa->sa_family == AF_INET) {
                memset(out + length, 0, 10);
                out[length + 10] = out[length + 11] = 0xff;
                memcpy(out + length + 12, &((struct sockaddr_in *)sa)->sin_addr, 4);
            } else if (sa->sa_family == AF_INET6) memcpy(out + length, &((struct sockaddr_in6 *)sa)->sin6_addr, 16);
            else continue;
            length += 16;
        }
    }
    free(adapters);
    return (int)length;
}
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <time.h>
#include <dlfcn.h>

int64_t weir_idle_seconds(void) {
    void *library = dlopen("libsystemd.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!library) return -1;
    int (*open_bus)(void **) = dlsym(library, "sd_bus_open_system");
    int (*set_timeout)(void *, uint64_t) = dlsym(library, "sd_bus_set_method_call_timeout");
    int (*get)(void *, const char *, const char *, const char *, const char *, void *, char, void *) = dlsym(library, "sd_bus_get_property_trivial");
    void *(*unref)(void *) = dlsym(library, "sd_bus_unref");
    int64_t result = -1;
    void *bus = NULL;
    if (!open_bus || !unref || !set_timeout || !get || open_bus(&bus) < 0) goto done;
    if (set_timeout(bus, 100000) < 0) goto done;
    const char *service = "org.freedesktop.login1";
    const char *path = "/org/freedesktop/login1";
    const char *manager = "org.freedesktop.login1.Manager";
    int idle = 0;
    uint64_t start = 0;
    struct timespec now;
    if (get(bus, service, path, manager, "IdleHint", NULL, 'b', &idle) < 0) goto done;
    if (!idle) result = 0;
    else if (get(bus, service, path, manager, "IdleSinceHintMonotonic", NULL, 't', &start) >= 0 && start && !clock_gettime(CLOCK_MONOTONIC, &now)) {
        uint64_t seconds = start / 1000000;
        if (seconds <= (uint64_t)now.tv_sec) result = now.tv_sec - seconds;
    }
done:
    if (bus) unref(bus);
    dlclose(library);
    return result;
}
#endif

int weir_reverse_name(const uint8_t *ip, int ipv4, char *host, unsigned size) {
    if (ipv4) {
        struct sockaddr_in sa = {.sin_family = AF_INET};
        memcpy(&sa.sin_addr, ip + 12, 4);
        return getnameinfo((struct sockaddr *)&sa, sizeof(sa), host, size, NULL, 0, NI_NAMEREQD);
    }
    struct sockaddr_in6 sa = {.sin6_family = AF_INET6};
    memcpy(&sa.sin6_addr, ip, 16);
    return getnameinfo((struct sockaddr *)&sa, sizeof(sa), host, size, NULL, 0, NI_NAMEREQD);
}
