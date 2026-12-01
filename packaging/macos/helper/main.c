/* HK1 helper placeholder:HK2 replaces this with the XPC presence service.
 * It reports its version and proves it is running from inside the wrapper. */
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SYMVAULT_HELPER_VERSION
#define SYMVAULT_HELPER_VERSION "0.0.0"
#endif

static const char kInsideBundleSuffix[] =
    "/Symaira Vault.app/Contents/Library/LoginItems/"
    "Symaira Vault Helper.app/Contents/MacOS/symvault-helper";

/* HK1 direct-invocation probe. Under launchd the Objective-C/XPC adapter takes
 * over before this branch: launchd always sets XPC_SERVICE_NAME. */
extern void svk_helper_main(void);

/* launchd sets XPC_SERVICE_NAME to the job Label of
 * com.symaira.symvault.helper.plist, not to its MachServices name
 * (com.symaira.symvault.helper.xpc, which the adapter listens on). Comparing
 * with the Mach service name sent every launchd start into the direct probe:
 * the helper printed its version, exited 0 and never answered (HK5 run 3). */
static const char kLaunchdLabel[] = "com.symaira.symvault.helper";

int main(void) {
    /* An unrelated XPC_SERVICE_NAME inherited from a calling shell (for
     * example `ai.hermes.gateway`) must not divert the HK1 direct probe. */
    const char *service = getenv("XPC_SERVICE_NAME");
    if (service != NULL && strcmp(service, kLaunchdLabel) == 0) {
        svk_helper_main();
        return 0;
    }

    uint32_t size = 512;
    char *raw = malloc(size);
    if (raw == NULL) {
        fputs("helper: out of memory\n", stderr);
        return 2;
    }
    while (_NSGetExecutablePath(raw, &size) == -1) {
        char *larger = realloc(raw, size);
        if (larger == NULL) {
            free(raw);
            fputs("helper: out of memory\n", stderr);
            return 2;
        }
        raw = larger;
    }

    char real_path[PATH_MAX];
    if (realpath(raw, real_path) == NULL) {
        free(raw);
        fputs("helper: realpath failed\n", stderr);
        return 2;
    }
    free(raw);

    size_t length = strlen(real_path);
    size_t suffix_length = strlen(kInsideBundleSuffix);
    int inside = length > suffix_length &&
                 strcmp(real_path + length - suffix_length, kInsideBundleSuffix) == 0;

    printf("Symaira Vault Helper %s\n", SYMVAULT_HELPER_VERSION);
    printf("bundle=%s\n", inside ? "ok" : "fail");
    printf("realpath=%s\n", real_path);
    return inside ? 0 : 3;
}
