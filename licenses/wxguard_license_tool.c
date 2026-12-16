#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include "../common/wxguard_format.h"

static void write_be16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xffu);
    p[1] = (unsigned char)(v & 0xffu);
}

static void write_be64(unsigned char *p, uint64_t v)
{
    p[0] = (unsigned char)((v >> 56) & 0xffu);
    p[1] = (unsigned char)((v >> 48) & 0xffu);
    p[2] = (unsigned char)((v >> 40) & 0xffu);
    p[3] = (unsigned char)((v >> 32) & 0xffu);
    p[4] = (unsigned char)((v >> 24) & 0xffu);
    p[5] = (unsigned char)((v >> 16) & 0xffu);
    p[6] = (unsigned char)((v >> 8) & 0xffu);
    p[7] = (unsigned char)(v & 0xffu);
}

static int write_entire_file(const char *path, const unsigned char *buf, size_t len)
{
    FILE *fp = fopen(path, "wb");
    size_t nwritten;
    if (!fp) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return 0;
    }
    nwritten = fwrite(buf, 1, len, fp);
    fclose(fp);
    return nwritten == len;
}

static int load_private_key(const char *path, EVP_PKEY **out_pkey)
{
    FILE *fp = fopen(path, "rb");
    EVP_PKEY *pkey;
    if (!fp) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return 0;
    }
    pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!pkey) {
        fprintf(stderr, "failed to read private key from %s\n", path);
        return 0;
    }
    if (EVP_PKEY_id(pkey) != EVP_PKEY_ED25519) {
        fprintf(stderr, "private key must be Ed25519 for this wxguard skeleton\n");
        EVP_PKEY_free(pkey);
        return 0;
    }
    *out_pkey = pkey;
    return 1;
}

static int ed25519_sign(EVP_PKEY *pkey,
                        const unsigned char *msg,
                        size_t msg_len,
                        unsigned char **out_sig,
                        size_t *out_sig_len)
{
    EVP_MD_CTX *ctx = NULL;
    unsigned char *sig = NULL;
    size_t sig_len = 0;
    int ok = 0;

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        goto cleanup;
    }
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) != 1) {
        goto cleanup;
    }
    if (EVP_DigestSign(ctx, NULL, &sig_len, msg, msg_len) != 1) {
        goto cleanup;
    }
    sig = (unsigned char *)malloc(sig_len ? sig_len : 1u);
    if (!sig) {
        goto cleanup;
    }
    if (EVP_DigestSign(ctx, sig, &sig_len, msg, msg_len) != 1) {
        goto cleanup;
    }

    *out_sig = sig;
    *out_sig_len = sig_len;
    sig = NULL;
    ok = 1;

cleanup:
    if (ctx) {
        EVP_MD_CTX_free(ctx);
    }
    if (sig) {
        free(sig);
    }
    return ok;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "Usage: %s <output.wxl> <ed25519-private.pem> <customer> <domain|*> <ip|*> <not_before_epoch> <not_after_epoch>\n",
            argv0);
}

int main(int argc, char **argv)
{
    const char *customer;
    const char *domain;
    const char *ip;
    uint64_t not_before;
    uint64_t not_after;
    unsigned char *body = NULL;
    size_t body_len;
    unsigned char *sig = NULL;
    size_t sig_len = 0;
    unsigned char *out = NULL;
    size_t out_len;
    EVP_PKEY *pkey = NULL;
    uint16_t customer_len;
    uint16_t domain_len;
    uint16_t ip_len;

    if (argc != 8) {
        usage(argv[0]);
        return 1;
    }

    customer = argv[3];
    domain = argv[4];
    ip = argv[5];
    not_before = (uint64_t)strtoull(argv[6], NULL, 10);
    not_after = (uint64_t)strtoull(argv[7], NULL, 10);

    customer_len = (uint16_t)strlen(customer);
    domain_len = (uint16_t)strlen(domain);
    ip_len = (uint16_t)strlen(ip);

    if (!load_private_key(argv[2], &pkey)) {
        return 1;
    }

    body_len = WXL_FIXED_HEADER_LEN + domain_len + ip_len + customer_len;
    body = (unsigned char *)calloc(1, body_len);
    if (!body) {
        EVP_PKEY_free(pkey);
        return 1;
    }

    memcpy(body, WXL_MAGIC, 4);
    write_be16(body + 4, WXL_VERSION);
    write_be16(body + 6, 0);
    write_be64(body + 8, not_before);
    write_be64(body + 16, not_after);
    write_be16(body + 24, domain_len);
    write_be16(body + 26, ip_len);
    write_be16(body + 28, customer_len);
    write_be16(body + 30, 0);
    memcpy(body + 32, domain, domain_len);
    memcpy(body + 32 + domain_len, ip, ip_len);
    memcpy(body + 32 + domain_len + ip_len, customer, customer_len);

    if (!ed25519_sign(pkey, body, body_len, &sig, &sig_len)) {
        fprintf(stderr, "failed to sign license\n");
        EVP_PKEY_free(pkey);
        free(body);
        return 1;
    }

    out_len = body_len + 2u + sig_len;
    out = (unsigned char *)malloc(out_len);
    if (!out) {
        EVP_PKEY_free(pkey);
        free(body);
        free(sig);
        return 1;
    }

    memcpy(out, body, body_len);
    write_be16(out + body_len, (uint16_t)sig_len);
    memcpy(out + body_len + 2u, sig, sig_len);

    if (!write_entire_file(argv[1], out, out_len)) {
        fprintf(stderr, "failed to write license file\n");
        EVP_PKEY_free(pkey);
        free(body);
        free(sig);
        free(out);
        return 1;
    }

    fprintf(stdout, "global license written: %s\n", argv[1]);

    EVP_PKEY_free(pkey);
    free(body);
    free(sig);
    free(out);
    return 0;
}
