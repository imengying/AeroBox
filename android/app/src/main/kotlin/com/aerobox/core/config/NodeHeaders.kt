package com.aerobox.core.config

import org.json.JSONArray
import org.json.JSONObject

/** Shared parser for the node editor and the generated transport configuration. */
internal object NodeHeaders {
    fun parse(raw: String?): JSONObject? {
        val value = raw?.trim()?.takeIf(String::isNotEmpty) ?: return null
        if (value.startsWith("{")) {
            return JSONObject(value).also { headers ->
                headers.keys().forEach { name ->
                    require(validName(name))
                    when (val entry = headers.get(name)) {
                        is String -> require(validValue(entry))
                        is JSONArray -> (0 until entry.length()).forEach { index ->
                            require(entry.get(index) is String && validValue(entry.getString(index)))
                        }
                        else -> error("Header values must be strings or arrays of strings")
                    }
                }
            }.takeIf { it.length() > 0 }
        }

        val headers = JSONObject()
        value.replace("\r\n", "\n").replace('\r', '\n').lineSequence().forEach { line ->
            // Colon-form header values may contain semicolons (for example cookies).
            // The compact name=value form uses semicolons to separate entries.
            val firstSeparator = line.indexOfFirst { it == ':' || it == '=' }
            val entries = if (firstSeparator >= 0 && line[firstSeparator] == '=') line.split(';') else listOf(line)
            entries.filter(String::isNotBlank).forEach { entry ->
                val separator = entry.indexOfFirst { it == ':' || it == '=' }
                require(separator > 0)
                val name = entry.substring(0, separator).trim()
                val headerValue = entry.substring(separator + 1).trim()
                require(validName(name) && validValue(headerValue))
                val key = headers.keys().asSequence().firstOrNull { it.equals(name, ignoreCase = true) } ?: name
                when (val previous = headers.opt(key)) {
                    null -> headers.put(key, headerValue)
                    is JSONArray -> previous.put(headerValue)
                    else -> headers.put(key, JSONArray().put(previous).put(headerValue))
                }
            }
        }
        return headers.takeIf { it.length() > 0 }
    }

    fun host(headers: JSONObject?): String? = headers?.keys()?.asSequence()
        ?.firstOrNull { it.equals("Host", ignoreCase = true) }
        ?.let { key ->
            when (val value = headers.get(key)) {
                is JSONArray -> (0 until value.length()).joinToString(",") { value.getString(it) }
                else -> value as String
            }
        }

    fun removeHost(headers: JSONObject): Boolean {
        val keys = headers.keys().asSequence().filter { it.equals("Host", ignoreCase = true) }.toList()
        keys.forEach(headers::remove)
        return keys.isNotEmpty()
    }

    fun equivalent(left: JSONObject?, right: JSONObject?): Boolean {
        val leftKeys = left?.keys()?.asSequence()?.toSet().orEmpty()
        val rightKeys = right?.keys()?.asSequence()?.toSet().orEmpty()
        return leftKeys == rightKeys && leftKeys.all { key ->
            val a = left!!.get(key)
            val b = right!!.get(key)
            when {
                a is JSONArray && b is JSONArray -> a.length() == b.length() &&
                    (0 until a.length()).all { a.getString(it) == b.getString(it) }
                a is String && b is String -> a == b
                else -> false
            }
        }
    }

    private fun validValue(value: String) = value.none { it < ' ' && it != '\t' || it == '\u007f' }
    private fun validName(value: String) = value.isNotEmpty() && value.all {
        it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "!#$%&'*+-.^_`|~"
    }
}
