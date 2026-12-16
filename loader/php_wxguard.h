#ifndef PHP_WXGUARD_H
#define PHP_WXGUARD_H

extern zend_module_entry wxguard_module_entry;
#define phpext_wxguard_ptr &wxguard_module_entry

#define PHP_WXGUARD_VERSION "0.3.0"

ZEND_BEGIN_MODULE_GLOBALS(wxguard)
    char *master_key;
    char *license_file;
    char *public_key;
    zend_bool debug_allow_decode;
ZEND_END_MODULE_GLOBALS(wxguard)

ZEND_EXTERN_MODULE_GLOBALS(wxguard)

#define WXGUARD_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(wxguard, v)

#endif /* PHP_WXGUARD_H */
