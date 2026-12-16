#ifndef WXGUARD_FORMAT_H
#define WXGUARD_FORMAT_H

#include <stdint.h>

#define WXG_MAGIC "WXG2"
#define WXL_MAGIC "WXL3"

#define WXG_VERSION 0x0002
#define WXL_VERSION 0x0003

#define WXG_FILE_ID_LEN 16
#define WXG_NONCE_LEN 12
#define WXG_TAG_LEN 16
#define WXG_AES_KEY_LEN 32
#define WXG_SIG_MAX_LEN 128

/* Protected script payload (embedded in protected .php stubs)
 *
 * Offset  Size  Description
 * 0       4     magic = "WXG2"
 * 4       2     version (big endian)
 * 6       2     flags
 * 8       8     issued_at (unix time, seconds)
 * 16      16    file_id
 * 32      4     payload_len
 * 36      12    AES-GCM nonce
 * 48      16    AES-GCM tag
 * 64      N     ciphertext
 */
#define WXG_PROTECTED_HEADER_LEN 64

#define WXG_FLAG_SOURCE_IS_PHP_BODY 0x0001
#define WXG_FLAG_SOURCE_IS_FULL_FILE  0x0002

/* Global license file (.wxl)
 *
 * Offset  Size  Description
 * 0       4     magic = "WXL3"
 * 4       2     version
 * 6       2     flags/reserved
 * 8       8     not_before
 * 16      8     not_after
 * 24      2     domain_len
 * 26      2     ip_len
 * 28      2     customer_len
 * 30      2     reserved
 * 32      A     domain bytes (utf-8, no trailing NUL)
 * 32+A    B     ip bytes
 * 32+A+B  C     customer bytes
 * ...     2     signature_len
 * ...     D     Ed25519 signature bytes
 */
#define WXL_FIXED_HEADER_LEN 32

#endif /* WXGUARD_FORMAT_H */
