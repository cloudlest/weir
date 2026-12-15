#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN 1
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <errno.h>
#endif
#include <stdlib.h>
#include <stdint.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/threading.h>
#include <mbedtls/net_sockets.h>
#include <psa/crypto.h>

#ifdef _WIN32
static void mutex_init(SRWLOCK *m) { InitializeSRWLock(m); }
static void mutex_free(SRWLOCK *m) { (void)m; }
static int mutex_lock(SRWLOCK *m) { AcquireSRWLockExclusive(m); return 0; }
static int mutex_unlock(SRWLOCK *m) { ReleaseSRWLockExclusive(m); return 0; }
#endif

int weir_tls_init(void) {
#ifdef _WIN32
    mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock);
    WSADATA info;
    if (WSAStartup(MAKEWORD(2,2), &info)) return -1;
#endif
    return psa_crypto_init() == PSA_SUCCESS ? 0 : -1;
}

void weir_tls_deinit(void) {
    mbedtls_psa_crypto_free();
#ifdef _WIN32
    WSACleanup();
    mbedtls_threading_free_alt();
#endif
}

typedef struct {
    uintptr_t fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context generator;
    mbedtls_x509_crt trust;
} Secure;

static int write_tls(void *opaque, const unsigned char *data, size_t len) {
    Secure *s = opaque;
#ifdef _WIN32
    int n = send(s->fd, (const char *)data, (int)len, 0);
#else
    int n = send((int)s->fd, data, len, MSG_NOSIGNAL);
#endif
    return n < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : n;
}

static int read_tls(void *opaque, unsigned char *data, size_t len) {
    Secure *s = opaque;
#ifdef _WIN32
    int n = recv(s->fd, (char *)data, (int)len, 0);
#else
    int n = recv((int)s->fd, data, len, 0);
#endif
    return n < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : n;
}

void weir_tls_free(Secure *s) {
    mbedtls_ssl_free(&s->ssl);
    mbedtls_ssl_config_free(&s->config);
    mbedtls_ctr_drbg_free(&s->generator);
    mbedtls_entropy_free(&s->entropy);
    mbedtls_x509_crt_free(&s->trust);
    free(s);
}

Secure *weir_tls_open(uintptr_t fd, int server, const uint8_t *key, const char *webhook_host, const char *ca) {
    Secure *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->fd = fd;
    mbedtls_ssl_init(&s->ssl);
    mbedtls_ssl_config_init(&s->config);
    mbedtls_entropy_init(&s->entropy);
    mbedtls_ctr_drbg_init(&s->generator);
    mbedtls_x509_crt_init(&s->trust);
    if (mbedtls_ctr_drbg_seed(&s->generator, mbedtls_entropy_func, &s->entropy, (const unsigned char *)"weir", 4)) goto fail;
    int role = server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
    if (mbedtls_ssl_config_defaults(&s->config, role, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) goto fail;
    mbedtls_ssl_conf_rng(&s->config, mbedtls_ctr_drbg_random, &s->generator);
    if (webhook_host) {
        if (!ca || server || mbedtls_x509_crt_parse_file(&s->trust, ca) < 0) goto fail;
        mbedtls_ssl_conf_ca_chain(&s->config, &s->trust, NULL);
        mbedtls_ssl_conf_authmode(&s->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        if (!key) goto fail;
        const unsigned char identity[] = "weir/1";
        mbedtls_ssl_conf_min_tls_version(&s->config, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_tls13_key_exchange_modes(&s->config, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL);
        if (mbedtls_ssl_conf_psk(&s->config, key, 32, identity, sizeof identity - 1)) goto fail;
        if (server) mbedtls_ssl_conf_new_session_tickets(&s->config, 0);
    }
    if (mbedtls_ssl_setup(&s->ssl, &s->config)) goto fail;
    if (webhook_host && mbedtls_ssl_set_hostname(&s->ssl, webhook_host)) goto fail;
    mbedtls_ssl_set_bio(&s->ssl, s, write_tls, read_tls, NULL);
    if (mbedtls_ssl_handshake(&s->ssl)) goto fail;
    return s;
fail:
    weir_tls_free(s);
    return NULL;
}

int weir_tls_write(Secure *s, const uint8_t *data, size_t len) {
    return mbedtls_ssl_write(&s->ssl, data, len);
}
int weir_tls_read(Secure *s, uint8_t *data, size_t len) {
    return mbedtls_ssl_read(&s->ssl, data, len);
}
