package org.json
const val TUN_CONFIG = """{"inbounds":[{"type":"tun","address":["10.7.0.1/30"]}]}"""
class JSONObject() {
    private val values = mutableMapOf<String, Any?>()
    fun getInt(name: String) = (values.getValue(name) as Number).toInt()
    fun getLong(name: String) = (values.getValue(name) as Number).toLong()
    fun getString(name: String) = values.getValue(name) as String
    fun getJSONArray(name: String) = values.getValue(name) as JSONArray
    fun put(name: String, value: Any?) = apply { values[name] = value }
}
class JSONArray(values: Collection<*> = emptyList<Any>()) {
    private val values = values.toMutableList()
    fun length() = values.size
    fun getInt(index: Int) = (values[index] as Number).toInt()
    fun getJSONArray(index: Int) = values[index] as JSONArray
    fun getJSONObject(index: Int) = values[index] as JSONObject
    fun put(value: Any?) = apply { values.add(value) }
    override fun toString() = values.joinToString(prefix = "[", postfix = "]", separator = ",") { "\"$it\"" }
}
