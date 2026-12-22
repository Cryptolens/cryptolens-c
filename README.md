# Devolens C SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you activate license keys and verify digitally signed licenses in your C applications.

For example, if you sell software that runs on an industrial controller, you can use the controller's serial number as the machine code when you [activate a device license](#activating-a-license).

If the controller has no internet connection, you can transfer a signed ML-DSA activation file to it and [verify the file offline](#offline-activation).

We recommend using our [C++ SDK](https://github.com/Cryptolens/cryptolens-cpp) whenever possible, as it supports more methods than the C SDK.

## Activating a license

You can use either your RSA public key from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or the one-line ML-DSA Publisher Public Key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). The SDK selects the signature algorithm based on the public key you pass to it.

To use the example below, build the library with OpenSSL 3.5 or later and link your application to the `cryptolens` CMake target.

```sh
cmake -S . -B build -DCRYPTOLENS_ENABLE_ML_DSA=ON
cmake --build build
```

Replace the access token, public key, product ID and license key with your own. The machine code should be unique to the device.

If you use `cryptolens_MC_set_machine_code`, include `<cryptolens/machine_code_computer_static.h>`. You can then pass `NULL` as the machine code when activating the license.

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

To retrieve a license without activating a new device, replace the call to `cryptolens_key_activate` with

```c
char *license = cryptolens_key_get(&error, token, public_key, product_id, key);
```

Both methods verify the signature, product ID and license key before returning the license as JSON. You can also use a PEM public key. If you already use `cryptolens_activate` with RSA, you can continue using it as before.

If either method fails, check `error.reason` and `error.subsystem`. See [Error codes](ERRORS.md) for details.

If you get `CRYPTOLENS_ER_LICENSE_KEY_NOT_RETURNED` (30), check that your access token allows the API to return the license key. This applies to both RSA and ML-DSA.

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

The last argument is the floating time interval in seconds. Use `0` for a regular activation. To retrieve a license, use `cryptolens_get_key_configured`.

## Build instructions

For the new methods, use the CMake build above. On Windows, add `-DCRYPTOLENS_USE_WINHTTP=ON` to use WinHTTP instead of libcurl. The Visual Studio project and manual build below cover the original RSA methods.

### Visual Studio

Build the project in `vsprojects/Cryptolens` with some platform and configuration (e.g. `Win32` and `Debug`).
This will create the `Cryptolens.lib` file in `vsprojects/Cryptolens/Cryptolens/$(Configuration)` or 
`vsprojects/Cryptolens/Cryptolens/x64/$(Configuration)` for platforms `Win32` and `x64`, respectively.

The `Cryptolens.lib` file can then be used in another project, together with the include files in the
`include/` directory. The `examples/CryptolensExamples` project is setup to build the example file
`examples/example_external_activate.c` in this way.

Thus, to build the example project, first build the library in `vsprojects/Cryptolens` and then build the example
project in `examples/CryptolensExamples`.

### CMake

To build the examples, run the following commands from the root of the repository.

```sh
cmake -S examples -B build-examples
cmake --build build-examples
```

### GCC/Clang

The example file can also be build manually with GCC or Clang using the following command (run from the root of the repository):
```
gcc -Iinclude/ -Ithird_party/cJSON/ src/cryptolens.c src/data_object.c src/decode_base64.c src/error.c src/machine_code_computer_static.c src/request_handler_curl.c src/response_parser_cJSON.c src/signature_verifier_openssl.c third_party/cJSON/cJSON.c third_party/openbsd/base64.c third_party/openbsd/strlcpy.c -lcrypto -lssl -lcurl examples/example_activate.c
```

### Running the tests

Add `-DCRYPTOLENS_BUILD_TESTS=ON` to the CMake command above, rebuild and run `ctest --test-dir build -C Release --output-on-failure` for a Release build. The tests use Node.js 24.7 or later to sign test licenses and run a local server. No account is needed.
