/*
 * NetworkCore node import C ABI for the iOS containing app.
 *
 * Source of truth: crates/node-import/src/ffi.rs. Keep the two in sync and bump
 * NETWORKCORE_IMPORT_ABI_VERSION on any incompatible change.
 *
 * Ownership:
 *   - The input text belongs to the caller and is only read during the call.
 *   - NetworkCoreImportBuffer values are owned by the library; release each one once
 *     with networkcore_import_free_buffer, also after a failing call.
 */
#ifndef NETWORKCORE_IMPORT_H
#define NETWORKCORE_IMPORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NETWORKCORE_IMPORT_ABI_VERSION 1u

#define NETWORKCORE_IMPORT_OK 0
#define NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT 1
#define NETWORKCORE_IMPORT_ERR_EMPTY 2
#define NETWORKCORE_IMPORT_ERR_TOO_LARGE 3
#define NETWORKCORE_IMPORT_ERR_UNRECOGNIZED 4
#define NETWORKCORE_IMPORT_ERR_PANIC_CAUGHT 5
#define NETWORKCORE_IMPORT_ERR_INTERNAL_ERROR 6
#define NETWORKCORE_IMPORT_ERR_UNSUPPORTED 7

typedef struct NetworkCoreImportBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} NetworkCoreImportBuffer;

uint32_t networkcore_import_abi_version(void);
int32_t networkcore_import_nodes(const uint8_t *text, size_t text_len, NetworkCoreImportBuffer *out);
/* node: JSON {"name": ..., "outbound": {...}}; out: the share link as UTF-8 text. */
int32_t networkcore_import_share_link(const uint8_t *node, size_t node_len, NetworkCoreImportBuffer *out);
/* license: JSON {"device_key", "device_alg", "license_cert_path"} (anx spec 2.4.1);
 * ANX outbounds imported afterwards carry it. An empty input clears it. */
int32_t networkcore_import_set_anx_license(const uint8_t *license, size_t license_len);
/*
 * Optional mesh Control device codec (node-import feature control-device-codec,
 * included by the embedded engine's mesh feature). No runtime handle, storage
 * or transport. Check this codec's version independently of the import ABI.
 *
 * Both inputs are borrowed and may be NULL only at length zero. args is local
 * JSON (at most 16 KiB). body is at most 1 MiB and takes unmodified Control
 * reply bytes for decoders or typed local evidence for REPORT_REQUEST.
 * out must be writable and disjoint from both inputs. Every call with non-NULL
 * out initializes it, including on failure, and it must be released with
 * networkcore_import_free_buffer. Failure returns only an IMPORT_ERR code and
 * an empty output. Output is UTF-8 JSON, at most 1 MiB. Treat successful
 * enrollment/config output and any credentials as secret.
 */
#define NETWORKCORE_MESH_DEVICE_CODEC_VERSION 1u
/* args: {"endpoint": <name>, "status"?: HTTP code}; empty body.
 * Names: directory, enroll, config, report, address_reassignment,
 * subnet_request, region_change, region_withdraw.
 * Output: {"method", "path", "sends_body", "outcome"}.
 * Outcome: success, credential_refused, refused, unexpected, or null without status.
 */
#define NETWORKCORE_MESH_DEVICE_ENDPOINT 1u
/* args: {"token","device_key","latencies"?: {<region>: milliseconds},"features":[...]};
 * empty body. Output: the HTTP enrollment request body. */
#define NETWORKCORE_MESH_DEVICE_ENROLL_REQUEST 2u
/* Empty args. Output: {"preferred", "regions":[{"code","subnet","borders":
 * [{"name","probe","key"}]}], "rejected"}. Only checked directory entries included. */
#define NETWORKCORE_MESH_DEVICE_DIRECTORY 3u
/* Both configuration decoders take {"reply_features":[...],"runtime_features":[...]}.
 * Both lists must include "mesh_native_keys", even for an empty inventory.
 * Output CONFIG: {"networks":[{"id","config"}], "region"}; ENROLLED:
 * {"device_id","device_token","config": <CONFIG result>}.
 * Projected network configs are layered Core configs without local private keys.
 * Region configuration has only checked directory entries and no responder.
 * request_pending is apply-time state, outside the region wire object.
 * The receiving runtime must validate the complete config with its local keys.
 */
#define NETWORKCORE_MESH_DEVICE_ENROLLED 4u
#define NETWORKCORE_MESH_DEVICE_CONFIG 5u
/* args: {}. body: {"instance_id"?,"features":[...],"networks":[
 * {"id","running","address"?,"static_key"?}]}.
 * Provide current, applied managed network evidence. address is a canonical
 * local interface address with its prefix. static_key is the public key and
 * can be sent before admission (running=false).
 * Supported features: mesh, mesh_address_allocations, mesh_native_keys,
 * mesh_region_info. Output: the HTTP report request body.
 */
#define NETWORKCORE_MESH_DEVICE_REPORT_REQUEST 6u
uint32_t networkcore_import_mesh_device_codec_version(void);
int32_t networkcore_import_mesh_device_codec(uint32_t operation,
                                             const uint8_t *args, size_t args_len,
                                             const uint8_t *body, size_t body_len,
                                             NetworkCoreImportBuffer *out);

void networkcore_import_free_buffer(NetworkCoreImportBuffer buffer);

#ifdef __cplusplus
}
#endif

#endif /* NETWORKCORE_IMPORT_H */
