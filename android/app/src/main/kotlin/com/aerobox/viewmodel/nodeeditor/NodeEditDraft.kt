package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.ConfigGenerator
import com.aerobox.core.config.NodeHeaders
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.effectiveTransportType
import org.json.JSONObject
import java.util.Base64
import java.util.UUID

data class NodeEditDraft(
    val original: ProxyNode,
    val edits: Map<String, String> = emptyMap(),
    val sourceFingerprint: String = NodeDraftStore.fingerprint(original)
) {
    fun value(field: NodeEditField): String = edits[field.key] ?:
        field.read(if (field.key == "fingerprint") node() else original)
    fun change(key: String, value: String): NodeEditDraft {
        val field = requireNotNull(NodeEditFields.byKey[key])
        if (this.value(field) == value) return this
        var next = edits
        fun set(fieldKey: String, fieldValue: String) {
            val field = requireNotNull(NodeEditFields.byKey[fieldKey])
            val explicitTlsDisable = fieldKey == "fingerprint" && fieldValue.isEmpty() && original.fingerprint == null
            next = if (fieldValue == field.read(original) && !explicitTlsDisable) next - fieldKey
                else next + (fieldKey to fieldValue)
        }
        set(key, value)
        val current = node()
        if (current.type == ProxyType.HTTP || current.effectiveTransportType() == "ws") {
            if (key == "transportHost") {
                try {
                    val headers = NodeHeaders.parse(current.transportHeaders) ?: JSONObject()
                    val originalHeaders = NodeHeaders.parse(original.transportHeaders)
                    if (NodeHeaders.host(headers) != null || NodeHeaders.host(originalHeaders) != null) {
                        val hostKey = headers.keys().asSequence().firstOrNull { it.equals("Host", true) }
                            ?: originalHeaders?.keys()?.asSequence()?.firstOrNull { it.equals("Host", true) }
                            ?: "Host"
                        NodeHeaders.removeHost(headers)
                        value.trim().takeIf(String::isNotEmpty)?.let { host ->
                            val originalKey = originalHeaders?.keys()?.asSequence()?.firstOrNull { it.equals("Host", true) }
                            headers.put(hostKey, if (host == original.transportHost && originalKey != null) {
                                originalHeaders.get(originalKey)
                            } else host)
                        }
                        set("transportHeaders", if (NodeHeaders.equivalent(headers, originalHeaders)) {
                            original.transportHeaders.orEmpty()
                        } else if (headers.length() == 0) "" else headers.toString())
                    }
                } catch (_: Exception) {
                    // Keep malformed header text in the draft for field validation.
                }
            } else if (key == "transportHeaders") {
                try {
                    val previousHost = runCatching { NodeHeaders.host(NodeHeaders.parse(current.transportHeaders)) }.getOrNull()
                    val nextHost = NodeHeaders.host(NodeHeaders.parse(value))
                    if (previousHost != null || nextHost != null) set("transportHost", nextHost.orEmpty())
                } catch (_: Exception) {
                    // Do not replace Host while the header field is incomplete.
                }
            }
        }
        return copy(edits = next)
    }
    val changed: Boolean get() = edits.isNotEmpty()
    fun node(): ProxyNode = NodeEditFields.all.fold(original) { current, field ->
        edits[field.key]?.let { field.write(current, it) } ?: current
    }

    fun errors(): Map<String, Int> {
        val node = node()
        return buildMap {
            NodeEditFields.all.filter { it.visible(node) }.forEach { field ->
                val raw = value(field)
                val value = if (field.key == "obfsPassword") raw else raw.trim()
                val required = when (field.key) {
                    "name", "server", "port", "uuid" -> true
                    "password" -> node.type !in setOf(ProxyType.SOCKS, ProxyType.HTTP, ProxyType.NAIVE)
                    "obfsPassword" -> !node.obfsType.isNullOrBlank()
                    else -> false
                }
                val error = when {
                    required && value.isEmpty() -> R.string.node_edit_required
                    field.key == "port" && (value.toIntOrNull() ?: 0) !in 1..65535 -> R.string.node_edit_invalid_port
                    field.input == EditorInput.NUMBER && value.isNotEmpty() &&
                        (value.toIntOrNull() == null || value.toIntOrNull()!! < 0) -> R.string.node_edit_invalid_number
                    field.key == "server" && (value.any(Char::isWhitespace) || value.any { it in "/?#@" }) -> R.string.node_edit_invalid_server
                    // VMess/VLESS also accept arbitrary IDs, which the core maps to UUIDv5.
                    field.key == "uuid" && node.type == ProxyType.TUIC && value.isNotEmpty() && !validUuid(value) -> R.string.node_edit_invalid_uuid
                    field.key in setOf("transportHeaders", "naiveExtraHeaders") && !validHeaders(value) -> R.string.node_edit_invalid_headers
                    field.key == "publicKey" && value.isNotEmpty() && !validRealityKey(value) -> R.string.node_edit_invalid_public_key
                    field.key == "shortId" && value.isNotEmpty() &&
                        (value.length > 16 || value.length % 2 != 0 || !value.all { it in "0123456789abcdefABCDEF" }) -> R.string.node_edit_invalid_short_id
                    field.key == "mldsa65Verify" && value.isNotEmpty() && !validMldsa65Verify(value) -> R.string.node_edit_invalid_mldsa65_verify
                    field.key == "sni" && !node.publicKey.isNullOrBlank() && value.isBlank() &&
                        ConfigGenerator.isIpLiteral(node.server.trim()) -> R.string.error_reality_requires_sni
                    field.key == "serverPorts" && !validPorts(value) -> R.string.node_edit_invalid_ports
                    else -> NodeEditValidation.fieldError(field, value, node)
                }
                if (error != null) put(field.key, error)
            }
            NodeEditValidation.combinationErrors(node).forEach { (key, error) ->
                if (key !in this) put(key, error)
            }
        }
    }

    private fun validUuid(value: String) = runCatching {
        (value.length == 32 && value.all { it in "0123456789abcdefABCDEF" }) ||
            (value.length == 36 && UUID.fromString(value).toString().equals(value, ignoreCase = true))
    }.getOrDefault(false)

    private fun validRealityKey(value: String) = runCatching {
        Base64.getUrlDecoder().decode(value).size == 32
    }.getOrDefault(false)

    private fun validMldsa65Verify(value: String) = !value.contains('=') && runCatching {
        Base64.getUrlDecoder().decode(value).size == 1952
    }.getOrDefault(false)

    private fun validHeaders(value: String): Boolean = runCatching { NodeHeaders.parse(value) }.isSuccess

    private fun validPorts(value: String): Boolean = value.isBlank() || value.split(',').all { part ->
        val ports = part.trim().split(':', '-').map(String::trim)
        ports.size in 1..2 && ports.all { (it.toIntOrNull() ?: 0) in 1..65535 } &&
            (ports.size == 1 || ports[0].toInt() <= ports[1].toInt())
    }
}
