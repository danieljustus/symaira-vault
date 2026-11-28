/* HK2 XPC client seam. The transport is thin: request JSON is produced by
 * symvault-hk's protocol layer, reply JSON is consumed there. Not linked into
 * the shipped CLI in HK2; HK3/HK5 wire this into the signed CLI and verify the
 * Desktop -> CLI -> helper chain (T-HK15). */
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>

static const char kSymvaultMachService[] = "com.symaira.symvault.helper.xpc";

int symvault_hk_xpc_call(const char *request_json, char **reply_json) {
    if (request_json == NULL || reply_json == NULL) {
        return 2;
    }
    xpc_connection_t connection = xpc_connection_create_mach_service(
        kSymvaultMachService, NULL, 0);
    if (connection == NULL) {
        return 3;
    }
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block char *reply = NULL;
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_ERROR) {
            dispatch_semaphore_signal(done);
        }
    });
    xpc_connection_resume(connection);
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(request, "request", request_json);
    xpc_connection_send_message_with_reply(connection, request,
        dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0),
        ^(xpc_object_t answer) {
            if (answer != NULL && xpc_get_type(answer) == XPC_TYPE_DICTIONARY) {
                const char *text = xpc_dictionary_get_string(answer, "reply");
                if (text != NULL) {
                    reply = strdup(text);
                }
            }
            dispatch_semaphore_signal(done);
        });
    dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW,
        30LL * NSEC_PER_SEC));
    xpc_connection_cancel(connection);
    if (reply == NULL) {
        return 4;
    }
    *reply_json = reply;
    return 0;
}
