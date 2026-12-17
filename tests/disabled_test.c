#include <stdio.h>
#include <cryptolens/cryptolens.h>

int main(void)
{
  cryptolens_error_t error = {0};
  cryptolens_t *client = cryptolens_init(&error);

  if (client || error.subsystem != CRYPTOLENS_ES_RH || error.reason != CRYPTOLENS_ER_DISABLED_API) {
    fprintf(stderr, "Expected NULL and a disabled API error, got subsystem %d, reason %d\n",
        error.subsystem, error.reason);
    return 1;
  }

  return 0;
}
