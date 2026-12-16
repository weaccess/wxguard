PHP_ARG_ENABLE(wxguard, whether to enable wxguard support,
[  --enable-wxguard           Enable wxguard support], no)

if test "$PHP_WXGUARD" != "no"; then
  PHP_NEW_EXTENSION(wxguard, wxguard.c, $ext_shared)
  PHP_ADD_LIBRARY(crypto, 1, WXGUARD_SHARED_LIBADD)
  PHP_SUBST(WXGUARD_SHARED_LIBADD)
fi
