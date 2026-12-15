#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static SERVICE_STATUS_HANDLE status_handle;
static SERVICE_STATUS state;
static volatile LONG done;
static int (*start)(void *);
static void *argument;

static void WINAPI service_command(DWORD command) {
    if (command == SERVICE_CONTROL_STOP || command == SERVICE_CONTROL_SHUTDOWN) {
        state.dwCurrentState = SERVICE_STOP_PENDING;
        state.dwControlsAccepted = 0;
        state.dwWaitHint = 10000;
        SetServiceStatus(status_handle,&state);
        InterlockedExchange(&done,1);
    }
}
static void WINAPI service_main(DWORD count, LPWSTR *args) {
    status_handle = RegisterServiceCtrlHandlerW(L"Weir",service_command);
    if (!status_handle) return;
    state.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    state.dwCurrentState = SERVICE_START_PENDING;
    state.dwWaitHint = 30000;
    SetServiceStatus(status_handle,&state);
    int result=start(argument);
    state.dwCurrentState = SERVICE_STOPPED;
    state.dwControlsAccepted = 0;
    state.dwWin32ExitCode = result ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
    state.dwServiceSpecificExitCode = result;
    SetServiceStatus(status_handle,&state);
}
static BOOL WINAPI console_command(DWORD event) {
    InterlockedExchange(&done,1);
    return TRUE;
}
int service_dispatch(int console,int (*run)(void *),void *arg) {
    if (console) {
        SetConsoleCtrlHandler(console_command,TRUE);
        return run(arg);
    }
    start=run;
    argument=arg;
    SERVICE_TABLE_ENTRYW dispatch[]={{L"Weir",service_main},{NULL,NULL}};
    return StartServiceCtrlDispatcherW(dispatch)?0:1;
}
void service_ready(void) {
    if(!status_handle) return;
    state.dwCurrentState = SERVICE_RUNNING;
    state.dwControlsAccepted = SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN;
    state.dwWaitHint=0;
    SetServiceStatus(status_handle,&state);
}
int service_stop(void) { return InterlockedCompareExchange(&done,0,0); }
#else
#include <signal.h>
#include <sys/stat.h>
static volatile sig_atomic_t done;
static void stop_signal(int n) { (void)n; done=1; }
int service_dispatch(int console,int (*run)(void *),void *arg) {
    signal(SIGINT,stop_signal);
    signal(SIGTERM,stop_signal);
    signal(SIGPIPE,SIG_IGN);
    umask(0077);
    return run(arg);
}
void service_ready(void) {}
int service_stop(void) { return done; }
#endif
