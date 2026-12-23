# Devolens C SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you activate license keys and verify digitally signed licenses in your C applications.

## Supported licensing models

- Activate a license on a device and check expiry dates and feature flags in the verified JSON.
- Verify a downloaded ML-DSA activation file offline.
- Request a floating seat from a License Server or [deduct credits](#usage-based-licensing-and-feature-tracking) for individual operations.

[Installation](#installation) | [Activate a license](#activating-a-license) | [Offline activation](#offline-activation) | [Error codes](ERRORS.md)

## Installation

Build the library from the repository root with CMake and OpenSSL 3.5 or later. Link your application to the `cryptolens` target.

```sh
cmake -S . -B build -DCRYPTOLENS_ENABLE_ML_DSA=ON
cmake --build build
```

On Windows, add `-DCRYPTOLENS_USE_WINHTTP=ON` to the first command to use WinHTTP instead of libcurl. If your application uses C++, the [C++ SDK](https://github.com/Cryptolens/cryptolens-cpp) provides a wider range of methods.

## Activating a license

You can use either your RSA public key from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or the one-line ML-DSA Publisher Public Key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). The SDK selects the signature algorithm based on the public key you pass to it.

Create an [access token](https://app.cryptolens.io/User/AccessToken) with **Activate** permission. Replace the sample values with your token, public key, product ID and license key. Use a stable machine code that identifies this device.

```c
#include <stdio.h>
#include <cryptolens/cryptolens.h>

int main(void)
{
  const char *token = "YOUR_ACCESS_TOKEN";
  const char *public_key = "YOUR_PUBLIC_KEY";
  const int product_id = 1234;
  const char *key = "YOUR_LICENSE_KEY";
  const char *machine_code = "YOUR_MACHINE_CODE";

  cryptolens_error_t error = {0};
  char *license = cryptolens_key_activate(&error, token, public_key, product_id, key, machine_code);
  if (!license) {
    printf("Activation failed. Error code %d\n", error.reason);
    return 1;
  }

  /* Check the features, machine code and expiry as needed in your application. */
  puts(license);
  cryptolens_free_claims(license);
  return 0;
}
```

If you use `cryptolens_MC_set_machine_code`, include `<cryptolens/machine_code_computer_static.h>`. You can then pass `NULL` as the machine code when activating the license.

### License lookup

To look up a key without registering another device, use a token with **Get Key** permission and replace the activation call with this line.

```c
char *license = cryptolens_key_get(&error, token, public_key, product_id, key);
```

Both functions verify the signature, product ID and license key. Check the returned JSON for the features, expiry date and device restrictions that apply to your application. Call `cryptolens_free_claims` when you finish reading it.

If either method fails, check `error.reason` and `error.subsystem`. See [Error codes](ERRORS.md) for details.

Error `CRYPTOLENS_ER_LICENSE_KEY_NOT_RETURNED` (30) means the signed response is missing `Key`. If you use field masking, include this field so the SDK can compare it with the key you supplied.

### Offline activation

If you have downloaded an ML-DSA activation file, you can verify it without connecting to the API.

```c
char *license = cryptolens_verify_ml_dsa_activation_file("license.skm", public_key, product_id, key);
if (license) {
  /* Use the verified license here. */
  cryptolens_free_claims(license);
}
```

### License Server

To activate a license through your own License Server, set the server address as shown below. Use the License Server response public key for locally signed licenses and the publisher public key for responses signed by Devolens.

```c
cryptolens_license_options_t options = {public_key, "https://licenses.example.com", CRYPTOLENS_LICENSE_AUTO};
char *license = cryptolens_activate_configured(&error, &options, token, product_id, key, machine_code, 0);
```

The last argument is the floating interval in seconds. Use `0` for a regular activation. For a floating license, pass a positive interval and renew the seat before it expires. To look up a key on the same server, use `cryptolens_get_key_configured`.

## Common use cases

- **Software bundled with hardware.** If the license belongs to an industrial controller, use its serial number as the machine code. Check the same value against the license when your software starts.
- **Disconnected devices.** Transfer the signed `.skm` file to the device and [verify it locally](#offline-activation) with the public key for the signer.

## Usage-based licensing and feature tracking

For [usage-based licensing](https://help.cryptolens.io/licensing-models/usage-based), store the number of credits in a data object on the license. Call `cryptolens_DO_key_decrement` before starting a job. Enable the lower bound and set it to zero. Run the job only if the debit succeeds. Use `cryptolens_DO_key_increment` to add credits from a trusted service. See the [data object functions](include/cryptolens/data_objects.h).

To [collect feature usage data](https://help.cryptolens.io/examples/data-collection), report an event such as `JobCompleted` through the Web API’s `AI/RegisterEvent` endpoint. This is a separate request and leaves the balance unchanged.

## Build instructions

> Use the [installation steps](#installation) for the current API. The Visual Studio and manual GCC/Clang instructions below cover the original RSA implementation. Existing applications can keep using `cryptolens_activate`.

### Visual Studio

Build `vsprojects/Cryptolens` for your target platform and configuration. Visual Studio writes `Cryptolens.lib` to the following directories.

- **Win32** — `vsprojects/Cryptolens/Cryptolens/$(Configuration)`
- **x64** — `vsprojects/Cryptolens/Cryptolens/x64/$(Configuration)`

Link the library and add `include/` to your include path. To try `examples/example_external_activate.c`, build `examples/CryptolensExamples` after building the library.

### CMake

To build the examples, run the following commands from the root of the repository.

```sh
cmake -S examples -B build-examples
cmake --build build-examples
```

### GCC/Clang

To compile `examples/example_activate.c` directly, run this command from the repository root.

```
gcc -Iinclude/ -Ithird_party/cJSON/ src/cryptolens.c src/data_object.c src/decode_base64.c src/error.c src/machine_code_computer_static.c src/request_handler_curl.c src/response_parser_cJSON.c src/signature_verifier_openssl.c third_party/cJSON/cJSON.c third_party/openbsd/base64.c third_party/openbsd/strlcpy.c -lcrypto -lssl -lcurl examples/example_activate.c
```

### Running the tests

Add `-DCRYPTOLENS_BUILD_TESTS=ON` to the first [installation command](#installation), rebuild and run `ctest --test-dir build -C Release --output-on-failure` for a Release build. The tests use Node.js 24.7 or later to sign test licenses and run a local server. No account is needed.

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to add activation to a C application or handle a failed license check. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.
