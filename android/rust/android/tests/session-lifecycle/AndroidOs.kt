package android.os
class ParcelFileDescriptor(val fd: Int = 9) : AutoCloseable {
    var closed = false
    var closeCalls = 0
    var closeFailure: Throwable? = null
    val fileDescriptor = java.io.FileDescriptor()
    override fun close() {
        closeCalls++
        closed = true
        closeFailure?.let { throw it }
    }
    companion object { fun fromFd(fd: Int) = ParcelFileDescriptor(fd) }
}
object Build { object VERSION { const val SDK_INT = 31 } }
interface ParcelCreator<T> { fun createFromParcel(parcel: Parcel): T }
class Parcel private constructor() {
    var value: Any? = null
    fun setDataPosition(position: Int) {}
    fun recycle() { value = null }
    companion object { fun obtain() = Parcel() }
}
