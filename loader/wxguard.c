#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "php_wxguard.h"
#include "ext/standard/info.h"
#include "Zend/zend_compile.h"
#include "Zend/zend_execute.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>

#include "../common/wxguard_format.h"

ZEND_DECLARE_MODULE_GLOBALS(wxguard)

static zend_op_array *(*wxguard_prev_compile_file)(zend_file_handle *file_handle, int type) = NULL;

typedef struct _wxguard_license_info {
    uint64_t not_before;
    uint64_t not_after;
    char *domain;
    char *ip;
    char *customer;
} wxguard_license_info;

static uint16_t wxg_read_be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t wxg_read_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | ((uint32_t)p[3]);
}

static uint64_t wxg_read_be64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56)
         | ((uint64_t)p[1] << 48)
         | ((uint64_t)p[2] << 40)
         | ((uint64_t)p[3] << 32)
         | ((uint64_t)p[4] << 24)
         | ((uint64_t)p[5] << 16)
         | ((uint64_t)p[6] << 8)
         | ((uint64_t)p[7]);
}

static void wxg_bin2hex(const unsigned char *src, size_t len, char *dst)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        dst[i * 2] = hex[(src[i] >> 4) & 0x0f];
        dst[i * 2 + 1] = hex[src[i] & 0x0f];
    }
    dst[len * 2] = '\0';
}

static zend_bool wxg_has_protected_extension(const char *path)
{
    const char *dot = strrchr(path, '.');
    return dot && strcmp(dot, ".wxs") == 0;
}

static zend_bool wxg_read_entire_file(const char *path, unsigned char **out, size_t *out_len)
{
    FILE *fp = NULL;
    long len;
    unsigned char *buf = NULL;
    size_t nread;

    fp = fopen(path, "rb");
    if (!fp) {
        return 0;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }
    len = ftell(fp);
    if (len < 0) {
        fclose(fp);
        return 0;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }

    buf = (unsigned char *)malloc((size_t)len + 1u);
    if (!buf) {
        fclose(fp);
        return 0;
    }

    nread = fread(buf, 1, (size_t)len, fp);
    fclose(fp);
    if (nread != (size_t)len) {
        free(buf);
        return 0;
    }

    buf[nread] = '\0';
    *out = buf;
    *out_len = nread;
    return 1;
}

static zend_bool wxg_derive_content_key(const char *master_secret,
                                        const unsigned char file_id[WXG_FILE_ID_LEN],
                                        unsigned char out_key[WXG_AES_KEY_LEN])
{
    unsigned int out_len = 0;
    unsigned char data[WXG_FILE_ID_LEN + 15];
    const char *label = "wxguard-file-v2";

    memcpy(data, file_id, WXG_FILE_ID_LEN);
    memcpy(data + WXG_FILE_ID_LEN, label, strlen(label));

    if (!HMAC(EVP_sha256(),
              master_secret,
              (int)strlen(master_secret),
              data,
              WXG_FILE_ID_LEN + (int)strlen(label),
              out_key,
              &out_len)) {
        return 0;
    }

    return out_len == WXG_AES_KEY_LEN;
}

static zend_bool wxg_aes_gcm_decrypt(const unsigned char *ciphertext,
                                     size_t ciphertext_len,
                                     const unsigned char key[WXG_AES_KEY_LEN],
                                     const unsigned char nonce[WXG_NONCE_LEN],
                                     const unsigned char tag[WXG_TAG_LEN],
                                     unsigned char **out_plaintext,
                                     size_t *out_plaintext_len)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *plaintext = NULL;
    int written = 0;
    int final_len = 0;
    zend_bool ok = 0;

    plaintext = (unsigned char *)malloc(ciphertext_len + 1u);
    if (!plaintext) {
        goto cleanup;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        goto cleanup;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WXG_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto cleanup;
    }
    if (ciphertext_len > 0) {
        if (EVP_DecryptUpdate(ctx, plaintext, &written, ciphertext, (int)ciphertext_len) != 1) {
            goto cleanup;
        }
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, WXG_TAG_LEN, (void *)tag) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptFinal_ex(ctx, plaintext + written, &final_len) != 1) {
        goto cleanup;
    }

    plaintext[written + final_len] = '\0';
    *out_plaintext = plaintext;
    *out_plaintext_len = (size_t)(written + final_len);
    plaintext = NULL;
    ok = 1;

cleanup:
    if (ctx) {
        EVP_CIPHER_CTX_free(ctx);
    }
    if (plaintext) {
        free(plaintext);
    }
    return ok;
}

static void wxg_license_info_free(wxguard_license_info *lic)
{
    if (!lic) {
        return;
    }
    if (lic->domain) {
        free(lic->domain);
    }
    if (lic->ip) {
        free(lic->ip);
    }
    if (lic->customer) {
        free(lic->customer);
    }
    memset(lic, 0, sizeof(*lic));
}

static EVP_PKEY *wxg_load_public_key(const char *path)
{
    FILE *fp;
    EVP_PKEY *pkey;
    if (!path || !*path) {
        return NULL;
    }

    fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    pkey = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    fclose(fp);
    return pkey;
}

static zend_bool wxg_verify_signature(const unsigned char *msg,
                                      size_t msg_len,
                                      const unsigned char *sig,
                                      size_t sig_len,
                                      const char *pubkey_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *ctx = NULL;
    int rc;

    pkey = wxg_load_public_key(pubkey_path);
    if (!pkey) {
        return 0;
    }
    if (EVP_PKEY_id(pkey) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(pkey);
        return 0;
    }

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return 0;
    }

    rc = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey);
    if (rc != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return 0;
    }
    rc = EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len);

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc == 1;
}

static char *wxg_copy_field(const unsigned char *src, uint16_t len)
{
    char *out = (char *)malloc((size_t)len + 1u);
    if (!out) {
        return NULL;
    }
    memcpy(out, src, len);
    out[len] = '\0';
    return out;
}

static zend_bool wxg_load_and_verify_license(wxguard_license_info *out_lic)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    uint16_t version;
    uint16_t flags;
    uint16_t domain_len;
    uint16_t ip_len;
    uint16_t customer_len;
    size_t body_len;
    size_t sig_offset;
    uint16_t sig_len;

    memset(out_lic, 0, sizeof(*out_lic));

    if (!WXGUARD_G(license_file) || !*WXGUARD_G(license_file)) {
        return 0;
    }

    if (!wxg_read_entire_file(WXGUARD_G(license_file), &buf, &len)) {
        return 0;
    }

    if (len < WXL_FIXED_HEADER_LEN + 2u) {
        free(buf);
        return 0;
    }
    if (memcmp(buf, WXL_MAGIC, 4) != 0) {
        free(buf);
        return 0;
    }

    version = wxg_read_be16(buf + 4);
    flags = wxg_read_be16(buf + 6);
    if (version != WXL_VERSION) {
        free(buf);
        return 0;
    }

    out_lic->not_before = wxg_read_be64(buf + 8);
    out_lic->not_after = wxg_read_be64(buf + 16);
    domain_len = wxg_read_be16(buf + 24);
    ip_len = wxg_read_be16(buf + 26);
    customer_len = wxg_read_be16(buf + 28);

    body_len = WXL_FIXED_HEADER_LEN + (size_t)domain_len + (size_t)ip_len + (size_t)customer_len;
    if (len < body_len + 2u) {
        free(buf);
        return 0;
    }

    sig_offset = body_len;
    sig_len = wxg_read_be16(buf + sig_offset);
    if (len != body_len + 2u + sig_len) {
        free(buf);
        return 0;
    }

    if (!wxg_verify_signature(buf, body_len, buf + sig_offset + 2u, sig_len, WXGUARD_G(public_key))) {
        free(buf);
        return 0;
    }

    out_lic->domain = wxg_copy_field(buf + 32, domain_len);
    out_lic->ip = wxg_copy_field(buf + 32 + domain_len, ip_len);
    out_lic->customer = wxg_copy_field(buf + 32 + domain_len + ip_len, customer_len);

    free(buf);
    return out_lic->domain && out_lic->ip && out_lic->customer;
}

static void wxg_strtolower_inplace(char *s)
{
    while (*s) {
        *s = (char)tolower((unsigned char)*s);
        s++;
    }
}

static char *wxg_envdup(const char *name)
{
    const char *v = getenv(name);
    size_t len;
    char *out;
    if (!v || !*v) {
        return NULL;
    }
    len = strlen(v);
    out = (char *)malloc(len + 1u);
    if (!out) {
        return NULL;
    }
    memcpy(out, v, len + 1u);
    return out;
}

static char *wxg_current_host(void)
{
    char *host = wxg_envdup("WXGUARD_SERVER_NAME");
    char *p;

    if (!host) host = wxg_envdup("SERVER_NAME");
    if (!host) host = wxg_envdup("HTTP_HOST");
    if (!host) host = wxg_envdup("HOSTNAME");
    if (!host) return NULL;

    p = strchr(host, ':');
    if (p) {
        *p = '\0';
    }
    wxg_strtolower_inplace(host);
    return host;
}

static char *wxg_current_ip(void)
{
    char *ip = wxg_envdup("WXGUARD_REMOTE_ADDR");
    if (!ip) ip = wxg_envdup("REMOTE_ADDR");
    return ip;
}

static zend_bool wxg_match_domain(const char *rule, const char *host)
{
    size_t rule_len;
    size_t host_len;

    if (!rule || !*rule || strcmp(rule, "*") == 0) {
        return 1;
    }
    if (!host || !*host) {
        return 0;
    }
    if (strcasecmp(rule, host) == 0) {
        return 1;
    }

    rule_len = strlen(rule);
    host_len = strlen(host);

    if (rule_len > 2 && rule[0] == '*' && rule[1] == '.') {
        const char *suffix = rule + 1;
        size_t suffix_len = rule_len - 1;
        if (host_len >= suffix_len && strcasecmp(host + host_len - suffix_len, suffix) == 0) {
            return 1;
        }
    }

    return 0;
}

static zend_bool wxg_match_ip(const char *rule, const char *ip)
{
    if (!rule || !*rule || strcmp(rule, "*") == 0) {
        return 1;
    }
    if (!ip || !*ip) {
        return 0;
    }
    return strcmp(rule, ip) == 0;
}

static zend_bool wxg_enforce_license(const wxguard_license_info *lic)
{
    uint64_t now = (uint64_t)time(NULL);
    char *host = NULL;
    char *ip = NULL;
    zend_bool ok = 0;

    if (lic->not_before != 0 && now < lic->not_before) {
        return 0;
    }
    if (lic->not_after != 0 && now > lic->not_after) {
        return 0;
    }

    host = wxg_current_host();
    ip = wxg_current_ip();

    if (!wxg_match_domain(lic->domain, host)) {
        goto cleanup;
    }
    if (!wxg_match_ip(lic->ip, ip)) {
        goto cleanup;
    }

    ok = 1;
cleanup:
    if (host) free(host);
    if (ip) free(ip);
    return ok;
}

static zend_bool wxg_base64_decode_alloc(const unsigned char *src, size_t src_len,
                                         unsigned char **out, size_t *out_len)
{
    unsigned char *buf;
    int decoded_len;
    size_t effective_len = src_len;

    buf = (unsigned char *)malloc(((src_len + 3u) / 4u) * 3u + 1u);
    if (!buf) {
        return 0;
    }

    decoded_len = EVP_DecodeBlock(buf, src, (int)src_len);
    if (decoded_len < 0) {
        free(buf);
        return 0;
    }

    while (effective_len > 0 && src[effective_len - 1] == '=') {
        decoded_len--;
        effective_len--;
    }

    *out = buf;
    *out_len = (size_t)decoded_len;
    return 1;
}

static zend_bool wxg_extract_stub_payload(const unsigned char *buf, size_t len, zend_string **out_b64)
{
    const char *marker = "return wxguard_load('";
    const char *src = (const char *)buf;
    const char *start;
    const char *end;

    if (!buf || len == 0) {
        return 0;
    }

    start = strstr(src, marker);
    if (!start) {
        return 0;
    }
    start += strlen(marker);
    end = strchr(start, '\'');
    if (!end || end <= start) {
        return 0;
    }

    *out_b64 = zend_string_init(start, (size_t)(end - start), 0);
    return 1;
}

static zend_string *wxg_decrypt_protected_blob(const unsigned char *buf, size_t len, const char *origin, uint16_t *out_flags)
{
    unsigned char file_id[WXG_FILE_ID_LEN];
    uint16_t version;
    uint16_t flags = 0;
    uint32_t payload_len;
    unsigned char key[WXG_AES_KEY_LEN];
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0;
    wxguard_license_info lic;
    zend_string *result = NULL;

    if (!WXGUARD_G(master_key) || !*WXGUARD_G(master_key)) {
        zend_throw_error(NULL, "wxguard: wxguard.master_key is not configured");
        return NULL;
    }
    if (!WXGUARD_G(license_file) || !*WXGUARD_G(license_file)) {
        zend_throw_error(NULL, "wxguard: wxguard.license_file is not configured");
        return NULL;
    }
    if (!WXGUARD_G(public_key) || !*WXGUARD_G(public_key)) {
        zend_throw_error(NULL, "wxguard: wxguard.public_key is not configured");
        return NULL;
    }
    if (len < WXG_PROTECTED_HEADER_LEN) {
        zend_throw_error(NULL, "wxguard: protected payload too small for '%s'", origin ? origin : "<memory>");
        return NULL;
    }
    if (memcmp(buf, WXG_MAGIC, 4) != 0) {
        zend_throw_error(NULL, "wxguard: invalid magic for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    version = wxg_read_be16(buf + 4);
    flags = wxg_read_be16(buf + 6);
    if (version != WXG_VERSION) {
        zend_throw_error(NULL, "wxguard: unsupported protected payload version for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    memcpy(file_id, buf + 16, WXG_FILE_ID_LEN);
    payload_len = wxg_read_be32(buf + 32);

    if (len != WXG_PROTECTED_HEADER_LEN + (size_t)payload_len) {
        zend_throw_error(NULL, "wxguard: truncated or malformed payload for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    if (!wxg_load_and_verify_license(&lic)) {
        zend_throw_error(NULL, "wxguard: missing or invalid global license for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    if (!wxg_enforce_license(&lic)) {
        wxg_license_info_free(&lic);
        zend_throw_error(NULL, "wxguard: license restrictions failed for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    if (!wxg_derive_content_key(WXGUARD_G(master_key), file_id, key)) {
        wxg_license_info_free(&lic);
        zend_throw_error(NULL, "wxguard: key derivation failed for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    if (!wxg_aes_gcm_decrypt(buf + WXG_PROTECTED_HEADER_LEN,
                             payload_len,
                             key,
                             buf + 36,
                             buf + 48,
                             &plaintext,
                             &plaintext_len)) {
        wxg_license_info_free(&lic);
        zend_throw_error(NULL, "wxguard: decryption failed for '%s'", origin ? origin : "<memory>");
        return NULL;
    }

    result = zend_string_init((const char *)plaintext, plaintext_len, 0);
    if (out_flags) {
        *out_flags = flags;
    }

    wxg_license_info_free(&lic);
    free(plaintext);
    return result;
}

static zend_string *wxg_decrypt_protected_file(const char *path, uint16_t *out_flags)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    zend_string *payload_b64 = NULL;
    zend_string *decoded = NULL;

    if (!wxg_read_entire_file(path, &buf, &len)) {
        zend_throw_error(NULL, "wxguard: unable to read protected file '%s'", path);
        return NULL;
    }

    if (len >= 4 && memcmp(buf, WXG_MAGIC, 4) == 0) {
        decoded = wxg_decrypt_protected_blob(buf, len, path, out_flags);
        free(buf);
        return decoded;
    }

    if (!wxg_extract_stub_payload(buf, len, &payload_b64)) {
        free(buf);
        zend_throw_error(NULL, "wxguard: file '%s' is neither a raw WXG payload nor a wxguard PHP stub", path);
        return NULL;
    }
    free(buf);

    if (!wxg_base64_decode_alloc((const unsigned char *)ZSTR_VAL(payload_b64), ZSTR_LEN(payload_b64), &blob, &blob_len)) {
        zend_string_release(payload_b64);
        zend_throw_error(NULL, "wxguard: failed to decode embedded payload from '%s'", path);
        return NULL;
    }

    decoded = wxg_decrypt_protected_blob(blob, blob_len, path, out_flags);
    zend_string_release(payload_b64);
    free(blob);
    return decoded;
}


static zend_bool wxg_is_likely_full_file_legacy(zend_string *decoded)
{
    const unsigned char *p = (const unsigned char *)ZSTR_VAL(decoded);
    size_t i = 0;

    while (i < ZSTR_LEN(decoded) && isspace((unsigned char)p[i])) {
        i++;
    }

    if (i >= ZSTR_LEN(decoded)) {
        return 0;
    }

    return p[i] == '<';
}

static zend_string *wxg_build_runtime_source(zend_string *decoded, uint16_t flags)
{
    if (flags & WXG_FLAG_SOURCE_IS_PHP_BODY) {
        return zend_string_copy(decoded);
    }

    if (flags & WXG_FLAG_SOURCE_IS_FULL_FILE) {
        return strpprintf(0, "?>%s", ZSTR_VAL(decoded));
    }

    if (wxg_is_likely_full_file_legacy(decoded)) {
        return strpprintf(0, "?>%s", ZSTR_VAL(decoded));
    }

    return zend_string_copy(decoded);
}

static zend_op_array *wxg_compile_decoded_source(zend_string *decoded, uint16_t flags, const char *origin)
{
    zend_string *runtime_source;
    zend_op_array *op_array;

    runtime_source = wxg_build_runtime_source(decoded, flags);
    if (!runtime_source) {
        return NULL;
    }

    op_array = zend_compile_string(runtime_source,
                                   origin ? origin : "wxguard protected code",
                                   ZEND_COMPILE_POSITION_AFTER_OPEN_TAG);
    zend_string_release(runtime_source);
    return op_array;
}

static int wxg_execute_op_array(zend_op_array *op_array, zval *out_retval)
{
    zval local_retval;

    if (!op_array) {
        return FAILURE;
    }

    ZVAL_UNDEF(&local_retval);

    zend_try {
        zend_execute(op_array, &local_retval);
    } zend_catch {
        destroy_op_array(op_array);
        efree(op_array);
        zend_bailout();
    } zend_end_try();

    destroy_op_array(op_array);
    efree(op_array);

    if (out_retval) {
        if (Z_ISUNDEF(local_retval)) {
            ZVAL_TRUE(out_retval);
        } else {
            ZVAL_COPY_VALUE(out_retval, &local_retval);
        }
    } else if (!Z_ISUNDEF(local_retval)) {
        zval_ptr_dtor(&local_retval);
    }

    return SUCCESS;
}

PHP_FUNCTION(wxguard_load)
{
    zend_string *payload_b64;
    zend_string *origin = NULL;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    zend_string *decoded;
    zend_op_array *op_array;
    uint16_t flags = 0;
    zval retval;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STR(payload_b64)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR(origin)
    ZEND_PARSE_PARAMETERS_END();

    if (!wxg_base64_decode_alloc((const unsigned char *)ZSTR_VAL(payload_b64), ZSTR_LEN(payload_b64), &blob, &blob_len)) {
        zend_throw_error(NULL, "wxguard_load(): invalid base64 payload");
        RETURN_THROWS();
    }

    decoded = wxg_decrypt_protected_blob(blob, blob_len, origin ? ZSTR_VAL(origin) : "<embedded>", &flags);
    free(blob);
    if (!decoded) {
        RETURN_THROWS();
    }

    op_array = wxg_compile_decoded_source(decoded, flags, origin ? ZSTR_VAL(origin) : "wxguard protected code");
    zend_string_release(decoded);
    if (!op_array) {
        RETURN_THROWS();
    }

    ZVAL_UNDEF(&retval);
    if (wxg_execute_op_array(op_array, &retval) == FAILURE) {
        if (!Z_ISUNDEF(retval)) {
            zval_ptr_dtor(&retval);
        }
        RETURN_THROWS();
    }

    if (Z_ISUNDEF(retval)) {
        RETURN_TRUE;
    }

    RETURN_ZVAL(&retval, 1, 1);
}

PHP_FUNCTION(wxguard_decode_file)
{
    zend_string *path;
    zend_string *decoded;
    uint16_t flags = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(path)
    ZEND_PARSE_PARAMETERS_END();

    if (!WXGUARD_G(debug_allow_decode)) {
        zend_throw_error(NULL, "wxguard_decode_file() disabled; set wxguard.debug_allow_decode=1 for local debugging");
        RETURN_THROWS();
    }

    decoded = wxg_decrypt_protected_file(ZSTR_VAL(path), &flags);
    if (!decoded) {
        RETURN_THROWS();
    }

    RETVAL_STR(decoded);
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_wxguard_load, 0, 1, IS_MIXED, 0)
    ZEND_ARG_TYPE_INFO(0, payload_b64, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, origin_file, IS_STRING, 1)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_wxguard_decode_file, 0, 1, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, path, IS_STRING, 0)
ZEND_END_ARG_INFO()

static const zend_function_entry wxguard_functions[] = {
    PHP_FE(wxguard_load, arginfo_wxguard_load)
    PHP_FE(wxguard_decode_file, arginfo_wxguard_decode_file)
    PHP_FE_END
};

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("wxguard.master_key", "", PHP_INI_SYSTEM, OnUpdateString, master_key, zend_wxguard_globals, wxguard_globals)
    STD_PHP_INI_ENTRY("wxguard.license_file", "", PHP_INI_SYSTEM, OnUpdateString, license_file, zend_wxguard_globals, wxguard_globals)
    STD_PHP_INI_ENTRY("wxguard.public_key", "", PHP_INI_SYSTEM, OnUpdateString, public_key, zend_wxguard_globals, wxguard_globals)
    STD_PHP_INI_BOOLEAN("wxguard.debug_allow_decode", "0", PHP_INI_SYSTEM, OnUpdateBool, debug_allow_decode, zend_wxguard_globals, wxguard_globals)
PHP_INI_END()

static PHP_GINIT_FUNCTION(wxguard)
{
#if defined(COMPILE_DL_WXGUARD) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    wxguard_globals->master_key = NULL;
    wxguard_globals->license_file = NULL;
    wxguard_globals->public_key = NULL;
    wxguard_globals->debug_allow_decode = 0;
}

static zend_op_array *wxguard_compile_file(zend_file_handle *file_handle, int type)
{
    zend_string *decoded;
    zend_op_array *op_array;
    uint16_t flags = 0;

    if (!file_handle || !file_handle->filename || !wxg_has_protected_extension(ZSTR_VAL(file_handle->filename))) {
        return wxguard_prev_compile_file(file_handle, type);
    }

    decoded = wxg_decrypt_protected_file(ZSTR_VAL(file_handle->filename), &flags);
    if (!decoded) {
        return NULL;
    }

    op_array = wxg_compile_decoded_source(decoded, flags, ZSTR_VAL(file_handle->filename));
    zend_string_release(decoded);
    return op_array;
}

PHP_MINIT_FUNCTION(wxguard)
{
    REGISTER_INI_ENTRIES();
    wxguard_prev_compile_file = zend_compile_file;
    zend_compile_file = wxguard_compile_file;
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(wxguard)
{
    zend_compile_file = wxguard_prev_compile_file;
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_MINFO_FUNCTION(wxguard)
{
    php_info_print_table_start();
    php_info_print_table_header(2, "wxguard support", "enabled");
    php_info_print_table_row(2, "version", PHP_WXGUARD_VERSION);
    php_info_print_table_row(2, "format", "WXG2 / WXL3");
    php_info_print_table_row(2, "cipher", "AES-256-GCM");
    php_info_print_table_row(2, "license signature", "Ed25519");
    php_info_print_table_end();

    DISPLAY_INI_ENTRIES();
}

zend_module_entry wxguard_module_entry = {
    STANDARD_MODULE_HEADER_EX,
    NULL,
    NULL,
    "wxguard",
    wxguard_functions,
    PHP_MINIT(wxguard),
    PHP_MSHUTDOWN(wxguard),
    NULL,
    NULL,
    PHP_MINFO(wxguard),
    PHP_WXGUARD_VERSION,
    PHP_MODULE_GLOBALS(wxguard),
    PHP_GINIT(wxguard),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_WXGUARD
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(wxguard)
#endif
