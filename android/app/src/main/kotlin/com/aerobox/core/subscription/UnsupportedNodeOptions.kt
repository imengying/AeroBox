package com.aerobox.core.subscription

import com.aerobox.data.model.ProxyType
import org.json.JSONObject

/** Known options that cannot survive Android's node model or native conversion. */
internal object UnsupportedNodeOptions {
    fun find(type: ProxyType?, source: Any?): String? {
        val detour = lookup(source, "detour")
        if (detour != null && detour != "") return "detour"
        return "decryption".takeIf { type == ProxyType.VLESS && lookup(source, it) != null }
    }

    private fun lookup(source: Any?, path: String): Any? {
        var current = source
        for (name in path.split('.')) {
            current = when (val parent = current) {
                is JSONObject -> parent.keys().asSequence().firstOrNull { normalize(it) == name }?.let(parent::opt)
                is Map<*, *> -> parent.entries.firstOrNull { normalize(it.key.toString()) == name }?.value
                else -> null
            }
        }
        return current?.takeUnless { it == JSONObject.NULL }
    }

    private fun normalize(key: String) = key.lowercase().replace('-', '_')
}
