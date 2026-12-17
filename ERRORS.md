# C SDK error codes

If `cryptolens_key_activate` or `cryptolens_key_get` returns `NULL`, check `error.reason` for the error code and `error.subsystem` to see where it occurred. The same applies to `cryptolens_activate_configured` and `cryptolens_get_key_configured`.

## Activation and license lookup

The following codes apply when `error.subsystem` is `CRYPTOLENS_ES_MAIN`.

| Code | Name | What to check |
| --- | --- | --- |
| 13 | `CRYPTOLENS_ER_INVALID_SIGNATURE` | The SDK could not verify the license. Check the public key, product ID and license key. For locally signed responses, use the License Server's response public key. |
| 22 | `CRYPTOLENS_ER_UNKNOWN_SERVER_REPLY` | The SDK could not identify the server's reply. Check the server address and, if you run your own License Server, its logs. |
| 23 | `CRYPTOLENS_ER_INVALID_ACCESS_TOKEN` | Check that you copied the entire access token and that it is still valid. |
| 24 | `CRYPTOLENS_ER_ACCESS_DENIED` | Check that the token allows the requested operation on this product. |
| 25 | `CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER` | Check the product ID, license key, public key and any custom server URL. If you specified a signature algorithm, make sure it matches the public key. |
| 26 | `CRYPTOLENS_ER_PRODUCT_NOT_FOUND` | Check the product ID. |
| 27 | `CRYPTOLENS_ER_KEY_NOT_FOUND` | Check that the license key belongs to the specified product. |
| 28 | `CRYPTOLENS_ER_KEY_BLOCKED` | The license key is blocked. Check its status on the product page. |
| 29 | `CRYPTOLENS_ER_DEVICE_LIMIT_REACHED` | The activation limit has been reached. Check the activated devices or, for a floating license, the seats in use. |
| 30 | `CRYPTOLENS_ER_LICENSE_KEY_NOT_RETURNED` | Check that the access token allows the API to return the license key. The SDK needs it to verify that the signed license matches the key you requested. This applies to both RSA and ML-DSA. |

In the [activation example](README.md#activating-a-license), you can check for the device limit inside the `if (!license)` block.

```c
if (error.subsystem == CRYPTOLENS_ES_MAIN &&
    error.reason == CRYPTOLENS_ER_DEVICE_LIMIT_REACHED) {
  printf("The activation limit has been reached.\n");
}
```

## Other errors

| Code | Name | Meaning |
| --- | --- | --- |
| 11 | `CRYPTOLENS_ER_DISABLED_API` | The SDK was built with the HTTP request handler disabled. Use a build with libcurl or WinHTTP to make API calls. |
| 12 | `CRYPTOLENS_ER_ALLOC_FAILED` | The SDK could not allocate memory. This can occur in several subsystems, including `CRYPTOLENS_ES_MAIN`. |

Some subsystems use the same numbers for different errors. For example, code 30 from the response parser (`CRYPTOLENS_ES_RP`) means it could not parse the license. Only code 30 from `CRYPTOLENS_ES_MAIN` indicates that the license key was not returned.

If you get reason 10 from libcurl (subsystem `CRYPTOLENS_ES_RH`) or WinHTTP (subsystem 298), the HTTP request failed. Check the server address and whether the device can reach it. Include `error.extra` when reporting the problem.

```c
printf("Subsystem %d, reason %d, extra %d\n",
       error.subsystem, error.reason, error.extra);
```

Initialize the error object with `cryptolens_error_t error = {0};`. If you reuse it after a failed call, call `cryptolens_reset_error(&error)` first. Otherwise, the next call may return immediately with the previous error.

The error codes and subsystem names are defined in [error.h](include/cryptolens/error.h).

## Offline verification

`cryptolens_verify_ml_dsa_activation_file` and `cryptolens_verify_local_ml_dsa_license` return `NULL` on failure and do not take an error object. Check the product ID, license key and the public key of the signer. For a downloaded activation file, use the publisher public key and check that the application can read the file.
