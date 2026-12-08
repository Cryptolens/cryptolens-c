#pragma once

#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cryptolens_RH cryptolens_RH_t;
typedef struct cryptolens_RHP_builder cryptolens_RHP_builder_t;
//#ifdef CRYPTOLENS_COMPILING
#if 1
#else
typedef void cryptolens_RH_t;
typedef void cryptolens_RHP_builder_t;
#endif

cryptolens_RH_t *
#if defined(__cplusplus) || defined(CRYPTOLENS_COMPILING) || (defined(__STDC_VERSION__) && __STDC_VERSION__ > 201710L)
cryptolens_RH_new(cryptolens_error_t *);
#else
/* Keep the pre-C23 declaration for existing C callers. Pass an error object to the implementation. */
cryptolens_RH_new();
#endif

void
cryptolens_RH_destroy(cryptolens_RH_t *);

cryptolens_RHP_builder_t *
cryptolens_RHP_new(cryptolens_error_t *, cryptolens_RH_t *, char const*);

void
cryptolens_RHP_destroy(cryptolens_RHP_builder_t *);

void
cryptolens_RHP_add_argument(cryptolens_error_t *, cryptolens_RHP_builder_t *, char const*, char const*);

#if defined(CRYPTOLENS_ENABLE_ML_DSA) || defined(CRYPTOLENS_ENABLE_ML_KEM)
void
cryptolens_RHP_add_form_argument(cryptolens_error_t *, cryptolens_RHP_builder_t *, char const*, char const*);
#endif

char *
cryptolens_RHP_perform(cryptolens_error_t *, cryptolens_RHP_builder_t *);

#ifdef __cplusplus
}

inline cryptolens_RH_t *
cryptolens_RH_new()
{
  cryptolens_error_t error = cryptolens_error_t();
  return cryptolens_RH_new(&error);
}
#endif
