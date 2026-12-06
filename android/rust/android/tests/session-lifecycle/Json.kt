package org.json
const val TUN_CONFIG = """{"inbounds":[{"type":"tun","address":"10.7.0.1/30"}]}"""
class JSONObject() {
    private val values = mutableMapOf<String, Any?>()
    constructor(input: String) : this() {
        // JSON parsing is outside this boundary regression. Supply exactly the
        // documented fixture to the real controller; reject any other input.
        check(input == TUN_CONFIG) { "Unsupported JSON fixture: $input" }
        put("inbounds", JSONArray(listOf(JSONObject().put("type", "tun").put("address", "10.7.0.1/30"))))
    }
    fun getLong(name: String) = (values.getValue(name) as Number).toLong()
    fun getString(name: String) = values.getValue(name) as String
    fun optString(name: String) = values[name] as? String ?: ""
    fun optInt(name: String, fallback: Int) = values[name] as? Int ?: fallback
    fun optBoolean(name: String, fallback: Boolean) = values[name] as? Boolean ?: fallback
    fun getJSONObject(name: String) = values.getValue(name) as JSONObject
    fun getJSONArray(name: String) = values.getValue(name) as JSONArray
    fun optJSONArray(name: String) = values[name] as? JSONArray
    fun opt(name: String) = values[name]
    fun put(name: String, value: Any?) = apply { values[name] = value }
    companion object { val NULL = Any() }
}
class JSONArray(values: Collection<*> = emptyList<Any>()) {
    private val values = values.toMutableList()
    fun length() = values.size
    fun getJSONObject(index: Int) = values[index] as JSONObject
    fun getString(index: Int) = values[index] as String
    fun put(value: Any?) = apply { values.add(value) }
    override fun toString() = values.joinToString(prefix = "[", postfix = "]", separator = ",") { "\"$it\"" }
}
