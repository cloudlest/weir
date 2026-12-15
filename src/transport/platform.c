#ifndef _WIN32
#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/time.h>
#include <grp.h>
#include <unistd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
typedef int SOCKET;
#define closesocket close
#define INVALID_SOCKET (-1)
#else
#define WIN32_LEAN_AND_MEAN 1
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <io.h>
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

#define BAD ((uintptr_t)-1)

uint64_t weir_millis(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
#endif
}

uint64_t weir_time(void) { return (uint64_t)time(NULL); }
void weir_sleep(unsigned ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec t = {ms/1000,(ms%1000)*1000000L};
    nanosleep(&t,NULL);
#endif
}

static void timeouts(SOCKET fd) {
#ifdef _WIN32
    DWORD t = 4000;
#else
    struct timeval t = {4,0};
#endif
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,(const char *)&t,sizeof t);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,(const char *)&t,sizeof t);
}

static int blocking(SOCKET fd, int enable) {
#ifdef _WIN32
    u_long nonblocking = !enable;
    return ioctlsocket(fd,FIONBIO,&nonblocking);
#else
    int flags = fcntl(fd,F_GETFL,0);
    if (flags<0) return -1;
    return fcntl(fd,F_SETFL,enable ? flags & ~O_NONBLOCK : flags | O_NONBLOCK);
#endif
}

uintptr_t weir_tcp(const char *host, uint16_t port, int server) {
    char service[8];
    snprintf(service,sizeof service,"%u",(unsigned)port);
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = server ? AI_NUMERICHOST : 0;
    if (getaddrinfo(host,service,&hints,&list)) return BAD;
    SOCKET result = INVALID_SOCKET;
    for (struct addrinfo *p=list; p; p=p->ai_next) {
        SOCKET fd = socket(p->ai_family,SOCK_STREAM,IPPROTO_TCP);
        if (fd==INVALID_SOCKET) continue;
#ifndef _WIN32
        fcntl(fd,F_SETFD,FD_CLOEXEC);
#endif
        if (blocking(fd,0)!=0) goto failed;
        if (server) {
            int on=1;
#ifdef _WIN32
            setsockopt(fd,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(char *)&on,sizeof on);
#else
            setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
#endif
            if (bind(fd,p->ai_addr,(int)p->ai_addrlen) || listen(fd,32)) goto failed;
        } else {
            if (connect(fd,p->ai_addr,(int)p->ai_addrlen)) {
#ifdef _WIN32
                if (WSAGetLastError()!=WSAEWOULDBLOCK) goto failed;
                WSAPOLLFD pollfd = {fd,POLLOUT,0};
                if (WSAPoll(&pollfd,1,3500)<=0) goto failed;
#else
                if (errno!=EINPROGRESS) goto failed;
                struct pollfd pollfd = {fd,POLLOUT,0};
                if (poll(&pollfd,1,3500)<=0) goto failed;
#endif
                int err=0;
                socklen_t size=sizeof err;
                if (getsockopt(fd,SOL_SOCKET,SO_ERROR,(char *)&err,&size) || err) goto failed;
            }
            if (blocking(fd,1)) goto failed;
            timeouts(fd);
        }
        result=fd;
        break;
failed:
        closesocket(fd);
    }
    freeaddrinfo(list);
    return (uintptr_t)result;
}

uintptr_t weir_accept_tcp(uintptr_t listener, char *client) {
    struct sockaddr_storage addr;
    socklen_t len=sizeof addr;
    SOCKET s=accept((SOCKET)listener,(struct sockaddr *)&addr,&len);
    if (s==INVALID_SOCKET) return BAD;
#ifndef _WIN32
    fcntl(s,F_SETFD,FD_CLOEXEC);
#endif
    if (blocking(s,1) || getnameinfo((struct sockaddr *)&addr,len,client,64,NULL,0,NI_NUMERICHOST)) {
        closesocket(s);
        return BAD;
    }
    timeouts(s);
    return (uintptr_t)s;
}

#ifndef _WIN32
static gid_t weir_group(void) {
    struct group *group=getgrnam("weir");
    return group ? group->gr_gid : getegid();
}

uintptr_t weir_local(const char *path, int server) {
    struct sockaddr_un addr = {.sun_family=AF_UNIX};
    if (strlen(path)>=sizeof addr.sun_path) return BAD;
    strcpy(addr.sun_path,path);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) return BAD;
    timeouts(fd);
    if (!server) {
        if (!connect(fd,(struct sockaddr *)&addr,sizeof addr)) {
            struct ucred peer;
            socklen_t n=sizeof peer;
            if (!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n) && (peer.uid==0 || peer.uid==geteuid())) return fd;
        }
    } else {
        struct stat st;
        if (!lstat(path,&st)) {
            if (!S_ISSOCK(st.st_mode) || st.st_uid!=geteuid()) goto failed;
            if (!connect(fd,(struct sockaddr *)&addr,sizeof addr) || errno!=ECONNREFUSED || unlink(path)) goto failed;
        }
        if (bind(fd,(struct sockaddr *)&addr,sizeof addr)) goto failed;
        if (geteuid()==0 && chown(path,0,weir_group())) goto cleanup;
        if (chmod(path,geteuid()==0?0660:0600) || listen(fd,32) || blocking(fd,0)) goto cleanup;
        return fd;
    }
failed:
    close(fd);
    return BAD;
cleanup:
    unlink(path);
    goto failed;
}

uintptr_t weir_accept_local(uintptr_t *listener, int *role) {
    int fd=accept4((int)*listener,NULL,NULL,SOCK_CLOEXEC);
    if (fd<0) return BAD;
    struct ucred peer;
    socklen_t size=sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) || size!=sizeof peer) {
        close(fd);
        return BAD;
    }
    *role = peer.uid==0 || peer.uid==geteuid() ? 2 : 0;
    if (!*role && geteuid()==0) {
        const gid_t group=weir_group();
        if (peer.gid==group && group!=0) *role=1;
#ifdef SO_PEERGROUPS
        gid_t groups[256];
        size=sizeof groups;
        if (!getsockopt(fd,SOL_SOCKET,SO_PEERGROUPS,groups,&size)) {
            for (size_t i=0;i<size/sizeof(gid_t);i++) if (groups[i]==group && group!=0) *role=1;
        }
#endif
    }
    timeouts(fd);
    return fd;
}

void *weir_map(const char *path, size_t size, int create, uintptr_t *handle) {
    const int flags=(create ? O_RDWR|O_CREAT : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW;
    int fd=open(path,flags,0600);
    if(fd<0)return NULL;
    struct stat st;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1) goto fail;
    if(create) {
        if(st.st_uid!=geteuid() || flock(fd,LOCK_EX|LOCK_NB))goto fail;
        if(geteuid()==0 && fchown(fd,0,weir_group())) goto fail;
        if(fchmod(fd,geteuid()==0?0640:0600) || ftruncate(fd,(off_t)size))goto fail;
    } else if((size_t)st.st_size!=size || (st.st_uid!=0 && st.st_uid!=geteuid()))goto fail;
    void *ptr=mmap(NULL,size,create?PROT_READ|PROT_WRITE:PROT_READ,MAP_SHARED,fd,0);
    if(ptr==MAP_FAILED)goto fail;
    *handle=(uintptr_t)fd;
    return ptr;
fail:
    close(fd);
    return NULL;
}
void weir_unmap(void *ptr, size_t size, uintptr_t fd) { munmap(ptr,size); close((int)fd); }
void weir_shutdown(uintptr_t fd) { shutdown((int)fd,SHUT_RDWR); }
int weir_read(uintptr_t fd, int local, void *data, unsigned size, const atomic_bool *interrupted) {
    int n;
    do n=recv((int)fd,data,size,0); while(n<0 && errno==EINTR);
    return n;
}
int weir_write(uintptr_t fd, int local,const void *data,unsigned size) {
    int n;
    do n=send((int)fd,data,size,MSG_NOSIGNAL); while(n<0 && errno==EINTR);
    return n;
}
void weir_close(uintptr_t fd,int local) { close((int)fd); }
void weir_remove_socket(const char *path) { unlink(path); }
int weir_run_dir(const char *path) {
    struct stat st;
    if (lstat(path, &st) || !S_ISDIR(st.st_mode)) return -1;
    if (geteuid() == 0) {
        if (st.st_uid != 0) return -1;
        if (chown(path, 0, weir_group()) || chmod(path, 0750)) return -1;
    } else if (chmod(path, 0700)) return -1;
    return 0;
}
#else
static HANDLE create_pipe(int first) {
    SECURITY_ATTRIBUTES sa={sizeof sa,NULL,FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)", SDDL_REVISION_1,&sa.lpSecurityDescriptor,NULL)) return INVALID_HANDLE_VALUE;
    HANDLE pipe=CreateNamedPipeW(L"\\\\.\\pipe\\weir-control",PIPE_ACCESS_DUPLEX|(first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,32,65536,65536,1000,&sa);
    LocalFree(sa.lpSecurityDescriptor);
    return pipe;
}

uintptr_t weir_local(const char *path, int server) {
    if (server) return (uintptr_t)create_pipe(1);
    for (int i=0;i<3;i++) {
        HANDLE pipe=CreateFileW(L"\\\\.\\pipe\\weir-control",GENERIC_READ|FILE_WRITE_DATA,0,NULL,OPEN_EXISTING,
            SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
        if (pipe!=INVALID_HANDLE_VALUE) return (uintptr_t)pipe;
        if (GetLastError()!=ERROR_PIPE_BUSY || !WaitNamedPipeW(L"\\\\.\\pipe\\weir-control",1000))break;
    }
    return BAD;
}

uintptr_t weir_accept_local(uintptr_t *listener,int *role) {
    HANDLE pipe=(HANDLE)*listener;
    if (pipe==INVALID_HANDLE_VALUE) return BAD;
    if (!ConnectNamedPipe(pipe,NULL)) {
        DWORD error=GetLastError();
        if (error==ERROR_NO_DATA) DisconnectNamedPipe(pipe);
        if (error!=ERROR_PIPE_CONNECTED) return BAD;
    }
    HANDLE next=create_pipe(0);
    if(next==INVALID_HANDLE_VALUE){ DisconnectNamedPipe(pipe); return BAD; }
    *listener=(uintptr_t)next;
    *role=0;
    return (uintptr_t)pipe;
}

int weir_pipe_role(uintptr_t fd) {
    if (!ImpersonateNamedPipeClient((HANDLE)fd))return -1;
    BYTE storage[SECURITY_MAX_SID_SIZE];
    DWORD len=sizeof storage;
    BOOL admin=FALSE;
    if (CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,(PSID)storage,&len)) CheckTokenMembership(NULL,(PSID)storage,&admin);
    if (!RevertToSelf()) ExitProcess(3);
    return admin ? 2 : 0;
}

void *weir_map(const char *path,size_t size,int create,uintptr_t *handle) {
    HANDLE file=NULL;
    if (create) {
        SECURITY_ATTRIBUTES sa={sizeof sa,NULL,FALSE};
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0004;;;AU)",SDDL_REVISION_1,&sa.lpSecurityDescriptor,NULL)) return NULL;
        file=CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,(DWORD)size,L"Global\\WeirTelemetry");
        DWORD error=GetLastError();
        LocalFree(sa.lpSecurityDescriptor);
        if (file && error==ERROR_ALREADY_EXISTS) { CloseHandle(file); return NULL; }
    } else {
        file=OpenFileMappingW(FILE_MAP_READ,FALSE,L"Global\\WeirTelemetry");
    }
    if(!file)return NULL;
    void *view=MapViewOfFile(file,create?FILE_MAP_WRITE:FILE_MAP_READ,0,0,size);
    if(!view){CloseHandle(file);return NULL;}
    *handle=(uintptr_t)file;
    return view;
}
void weir_unmap(void *ptr,size_t size,uintptr_t fd) { UnmapViewOfFile(ptr); CloseHandle((HANDLE)fd); }
void weir_shutdown(uintptr_t fd) { shutdown((SOCKET)fd,SD_BOTH); }
int weir_read(uintptr_t fd,int local,void *data,unsigned size,const atomic_bool *interrupted) {
    if(!local)return recv((SOCKET)fd,data,size,0);
    DWORD n=0;
    uint64_t until=weir_millis()+4000;
    while (weir_millis()<until && !atomic_load(interrupted)) {
        DWORD available=0;
        if(!PeekNamedPipe((HANDLE)fd,NULL,0,NULL,&available,NULL)) return -1;
        if(available && ReadFile((HANDLE)fd,data,size,&n,NULL))return (int)n;
        Sleep(4);
    }
    return -1;
}
int weir_write(uintptr_t fd,int local,const void *data,unsigned size) {
    if(!local)return send((SOCKET)fd,data,size,0);
    DWORD n=0;
    uint64_t until=weir_millis()+4000;
    while (weir_millis()<until) {
        if(!WriteFile((HANDLE)fd,data,size>32768?32768:size,&n,NULL))return -1;
        if(n)return (int)n;
        Sleep(4);
    }
    return -1;
}
void weir_close(uintptr_t fd,int local) {
    if(local) CloseHandle((HANDLE)fd);
    else closesocket((SOCKET)fd);
}
void weir_remove_socket(const char *path) { (void)path; }
int weir_run_dir(const char *path) { (void)path; return 0; }
#endif

uint16_t weir_bound_port(uintptr_t socket) {
    struct sockaddr_in addr;
    socklen_t n = sizeof addr;
    if(getsockname((SOCKET)socket,(struct sockaddr *)&addr,&n)) return 0;
    return ntohs(addr.sin_port);
}
