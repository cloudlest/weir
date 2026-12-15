#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <locale.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <roapi.h>
#include <winstring.h>

static const GUID document_io = {0x6cd0e74e,0xee65,0x4489,{0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37}};
static const GUID xml_document = {0xf7f3a506,0x1e87,0x42d6,{0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94}};
static const GUID toast_factory = {0x04124b20,0x82c6,0x4229,{0xb1,0x09,0xfd,0x9e,0xd4,0x66,0x2b,0x53}};
static const GUID toast_manager = {0x50ac103f,0xd235,0x4598,{0xbb,0xef,0x98,0xfe,0x4d,0x1a,0x3a,0xd4}};

// These WinRT interfaces extend IInspectable. Each method follows its six inherited entries in the Windows SDK metadata.
typedef struct object { void **vtable; } Object;
typedef HRESULT (WINAPI *Query)(Object *, const GUID *, Object **);
typedef ULONG (WINAPI *Release)(Object *);
typedef HRESULT (WINAPI *LoadXml)(Object *, HSTRING);
typedef HRESULT (WINAPI *CreateToast)(Object *, Object *, Object **);
typedef HRESULT (WINAPI *WithId)(Object *, HSTRING, Object **);
typedef HRESULT (WINAPI *Show)(Object *, Object *);

int weir_toast(const char *title, const char *body) {
    HMODULE library = LoadLibraryExW(L"combase.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library) return -1;
    int result = -1;
    HRESULT (WINAPI *initialize)(RO_INIT_TYPE) = (void *)GetProcAddress(library, "RoInitialize");
    void (WINAPI *uninitialize)(void) = (void *)GetProcAddress(library, "RoUninitialize");
    HRESULT (WINAPI *string)(PCNZWCH, UINT32, HSTRING *) = (void *)GetProcAddress(library, "WindowsCreateString");
    HRESULT (WINAPI *destroy)(HSTRING) = (void *)GetProcAddress(library, "WindowsDeleteString");
    HRESULT (WINAPI *activate)(HSTRING, Object **) = (void *)GetProcAddress(library, "RoActivateInstance");
    HRESULT (WINAPI *factory)(HSTRING, const GUID *, Object **) = (void *)GetProcAddress(library, "RoGetActivationFactory");
    if (!initialize || !uninitialize || !string || !destroy || !activate || !factory) goto failed;
    if (FAILED(initialize(RO_INIT_MULTITHREADED))) goto failed;
    HSTRING names[5] = {0};
    Object *objects[7] = {0};
    char xml[8192];
    WCHAR wide[8192];
    int n = snprintf(xml, sizeof(xml), "<toast duration=\"short\"><visual><binding template=\"ToastGeneric\"><text>%s</text><text>%s</text></binding></visual></toast>", title, body);
    if (n <= 0 || n >= (int)sizeof(xml) || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, xml, -1, wide, ARRAYSIZE(wide))) goto done;
    const WCHAR *labels[] = {L"Windows.Data.Xml.Dom.XmlDocument", L"Windows.UI.Notifications.ToastNotification",
        L"Windows.UI.Notifications.ToastNotificationManager", L"Weir.Desktop", wide};
    for (size_t i = 0; i < ARRAYSIZE(labels); ++i) if (FAILED(string(labels[i], (UINT32)wcslen(labels[i]), &names[i]))) goto done;
    if (FAILED(activate(names[0], &objects[0]))) goto done;
    if (FAILED(((Query)objects[0]->vtable[0])(objects[0], &document_io, &objects[1]))) goto done;
    if (FAILED(((LoadXml)objects[1]->vtable[6])(objects[1], names[4]))) goto done;
    if (FAILED(((Query)objects[0]->vtable[0])(objects[0], &xml_document, &objects[2]))) goto done;
    if (FAILED(factory(names[1], &toast_factory, &objects[3]))) goto done;
    if (FAILED(((CreateToast)objects[3]->vtable[6])(objects[3], objects[2], &objects[4]))) goto done;
    if (FAILED(factory(names[2], &toast_manager, &objects[5]))) goto done;
    if (FAILED(((WithId)objects[5]->vtable[7])(objects[5], names[3], &objects[6]))) goto done;
    if (SUCCEEDED(((Show)objects[6]->vtable[6])(objects[6], objects[4]))) result = 0;
done:
    for (int i = 6; i >= 0; --i) if (objects[i]) ((Release)objects[i]->vtable[2])(objects[i]);
    for (size_t i = 0; i < ARRAYSIZE(names); ++i) if (names[i]) destroy(names[i]);
    uninitialize();
failed:
    FreeLibrary(library);
    return result;
}

int weir_set_startup(int enabled) {
    const WCHAR *key = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (!enabled) {
        LSTATUS result = RegDeleteKeyValueW(HKEY_CURRENT_USER, key, L"Weir");
        return result == ERROR_FILE_NOT_FOUND ? 0 : (int)result;
    }
    WCHAR command[32768];
    DWORD n = GetModuleFileNameW(NULL, command + 1, ARRAYSIZE(command) - 3);
    if (!n || n >= ARRAYSIZE(command) - 3) return -1;
    command[0] = command[n + 1] = L'"';
    command[n + 2] = 0;
    return (int)RegSetKeyValueW(HKEY_CURRENT_USER, key, L"Weir", REG_SZ, command, (n + 3) * sizeof(WCHAR));
}
#else
#include <dlfcn.h>

int weir_toast(const char *title, const char *body) {
    void *library = dlopen("libsystemd.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!library) return -1;
    int (*open_bus)(void **) = dlsym(library, "sd_bus_open_user");
    int (*set_timeout)(void *, uint64_t) = dlsym(library, "sd_bus_set_method_call_timeout");
    int (*call)(void *, const char *, const char *, const char *, const char *, void *, void *, const char *, ...) = dlsym(library, "sd_bus_call_method");
    void *(*unref)(void *) = dlsym(library, "sd_bus_unref");
    void *bus = NULL;
    int status = -1;
    if (open_bus && unref && call && set_timeout && open_bus(&bus) >= 0) {
        const char *name = "org.freedesktop.Notifications";
        if (set_timeout(bus, 1000000) == 0) {
            status = call(bus, name, "/org/freedesktop/Notifications", name, "Notify", NULL, NULL, "susssasa{sv}i",
                          "Weir", 0u, "weir", title, body, 0u, 0u, 6000);
        }
        unref(bus);
    }
    dlclose(library);
    return status < 0 ? -1 : 0;
}
#endif

void weir_time_locale(void) { setlocale(LC_TIME, ""); }

int weir_timestamp(uint64_t epoch, int format, char *out, size_t capacity) {
    if (epoch > 253402300799ULL) return 0;
    time_t t = (time_t)epoch;
    struct tm local;
#ifdef _WIN32
    if (localtime_s(&local, &t)) return 0;
#else
    if (!localtime_r(&t, &local)) return 0;
#endif
    const char *pattern = format == 0 ? "%X" : format == 1 ? "%Y-%m-%d" : "%Y-%m-%d %H:%M:%S";
    return (int)strftime(out, capacity, pattern, &local);
}

int64_t weir_calendar(int year, int month, int day, int hour, int minute, int second) {
    struct tm value = { .tm_year = year - 1900, .tm_mon = month - 1, .tm_mday = day, .tm_hour = hour,
        .tm_min = minute, .tm_sec = second, .tm_isdst = -1 };
    time_t result = mktime(&value);
    if (result < 0 || value.tm_year != year - 1900 || value.tm_mon != month - 1 || value.tm_mday != day ||
        value.tm_hour != hour || value.tm_min != minute || value.tm_sec != second) return -1;
    return (int64_t)result;
}
