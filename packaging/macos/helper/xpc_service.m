/* HK2 XPC transport for the Symaira Vault presence helper.
 *
 * Thin adapter only: the typed protocol, session, marker gate and keychain
 * operations live in the Rust staticlib (crates/symvault-hk). The peer check
 * uses the kernel-provided audit token via
 * xpc_connection_set_peer_code_signing_requirement; no caller-supplied PID is
 * ever consulted. No request can carry a passphrase, wrap key or gate key.
 */
#import <Foundation/Foundation.h>
#import <AppKit/NSWorkspace.h>
#import <xpc/xpc.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef SYMVAULT_HELPER_VERSION
#define SYMVAULT_HELPER_VERSION "0.0.0"
#endif

/* ADR 0057: Developer ID only, team M4744F3TAA, one executable identifier.
 * Marker OIDs 1.2.840.113635.100.6.2.6 (Developer ID intermediate) and
 * 1.2.840.113635.100.6.1.13 (Developer ID Application leaf). */
static const char kSymvaultPeerRequirement[] =
    "anchor apple generic and "
    "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
    "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "
    "certificate leaf[subject.OU] = \"M4744F3TAA\" and "
    "identifier \"com.symaira.symvault\"";

static const char kSymvaultMachService[] = "com.symaira.symvault.helper.xpc";

/* Implemented by crates/symvault-hk/src/cabi.rs. */
extern void *svk_service_new(const char *vault_root);
extern int svk_service_handle(void *service, const char *request_json, char **reply_json);
extern void svk_service_free(void *service);
extern void svk_free(char *value);
extern void svk_session_event(uint32_t code);

static void *g_service = NULL;

static void handle_peer_message(xpc_connection_t peer, xpc_object_t message) {
    const char *request = xpc_dictionary_get_string(message, "request");
    char *reply = NULL;
    int rc = svk_service_handle(g_service, request == NULL ? "" : request, &reply);
    if (reply == NULL) {
        /* Fail closed: never answer with a partial or guessed result. */
        reply = strdup("{\"version\":1,\"response\":{\"kind\":\"error\",\"code\":\"unknown_operation\",\"exit_code\":9}}");
    }
    /* A reply created from the request keeps the XPC reply bookkeeping intact;
     * a bare send_message is not a reply to send_message_with_reply. */
    xpc_object_t answer = xpc_dictionary_create_reply(message);
    if (answer == NULL) {
        svk_free(reply);
        return;
    }
    xpc_dictionary_set_string(answer, "reply", reply);
    xpc_dictionary_set_int64(answer, "rc", rc);
    xpc_connection_send_message(peer, answer);
    xpc_release(answer);
    svk_free(reply);
}

/* Lifecycle observers zeroise helper sessions without writing state.
 * Screen-lock events use the distributed notification name; the workspace
 * notifications cover sleep and logout/session resign (§4.2.2). */
static void install_lifecycle_observers(void) {
    NSNotificationCenter *workspace =
        [[NSWorkspace sharedWorkspace] notificationCenter];
    NSNotificationCenter *distributed =
        [NSDistributedNotificationCenter defaultCenter];
    NSOperationQueue *main_queue = [NSOperationQueue mainQueue];
    [workspace addObserverForName:NSWorkspaceWillSleepNotification
                           object:nil queue:main_queue
                       usingBlock:^(NSNotification *note) { (void)note; svk_session_event(1); }];
    [workspace addObserverForName:NSWorkspaceSessionDidResignActiveNotification
                           object:nil queue:main_queue
                       usingBlock:^(NSNotification *note) { (void)note; svk_session_event(3); }];
    [distributed addObserverForName:@"com.apple.screenIsLocked"
                             object:nil queue:main_queue
                         usingBlock:^(NSNotification *note) { (void)note; svk_session_event(2); }];
    /* Helper exit/restart needs no callback: sessions exist only in memory and
     * a relaunched helper starts with an empty table. */
}

static void handle_peer_event(xpc_connection_t peer, xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
        handle_peer_message(peer, event);
        return;
    }
    if (xpc_get_type(event) == XPC_TYPE_ERROR) {
        if (event == XPC_ERROR_CONNECTION_INVALID ||
            event == XPC_ERROR_CONNECTION_INTERRUPTED) {
            /* N-M6: an actual code-signing mismatch arrives as an invalid
             * connection event, not as a failure of the setter. The listener
             * marks that peer's context; only a marked peer is `peer_rejected`.
             * Ordinary disconnects stay neutral. No vault or request data. */
            if (xpc_connection_get_context(peer) != NULL) {
                fprintf(stderr, "helper.peer_rejected\n");
            } else {
                fprintf(stderr, "helper.connection_lost\n");
            }
            xpc_connection_cancel(peer);
        }
    }
}

void svk_helper_main(void) {
    @autoreleasepool {
        const char *root = getenv("SYMVAULT_VAULT");
        g_service = svk_service_new(root == NULL ? "" : root);
        /* One request at a time: recovery and session state are shared (I-5). */
        dispatch_queue_t requests = dispatch_queue_create(
            "com.symaira.vault.helper.requests", DISPATCH_QUEUE_SERIAL);
        install_lifecycle_observers();
        xpc_connection_t listener = xpc_connection_create_mach_service(
            kSymvaultMachService, NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
        if (listener == NULL) {
            fprintf(stderr, "helper: mach service unavailable\n");
            exit(2);
        }
        xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
            if (xpc_get_type(event) != XPC_TYPE_CONNECTION) {
                return;
            }
            xpc_connection_t peer = (xpc_connection_t)event;
            static int pin_failed_marker;
            xpc_connection_set_context(peer, NULL);
            if (xpc_connection_set_peer_code_signing_requirement(
                    peer, kSymvaultPeerRequirement) != 0) {
                /* Invalid requirement is a programming error: refuse the peer
                 * and mark it so the invalid-connection event is labelled as
                 * a rejected peer rather than an ordinary disconnect. */
                xpc_connection_set_context(peer, &pin_failed_marker);
                fprintf(stderr, "helper.peer_rejected\n"); /* no vault or request data */
                xpc_connection_cancel(peer);
                return;
            }
            xpc_connection_set_event_handler(peer, ^(xpc_object_t peer_event) {
                handle_peer_event(peer, peer_event);
            });
            xpc_connection_set_target_queue(peer, requests);
            xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);
        dispatch_main();
    }
}
