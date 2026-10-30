import CryptoKit
import Foundation

// C ABI for the Device key (docs/adr/0004). Callers own every buffer: each out_*_len is the
// capacity on entry and the written length on return. Return 0 on success, a negative code
// otherwise; nothing here throws across the boundary.
private let ztOk: Int32 = 0
private let ztBadArgument: Int32 = -1
private let ztBufferTooSmall: Int32 = -2
private let ztUnavailable: Int32 = -3
private let ztCreateFailed: Int32 = -4
private let ztBadBlob: Int32 = -5
private let ztSignFailed: Int32 = -6

private func ztCopy(
    _ bytes: Data, _ out: UnsafeMutablePointer<UInt8>?, _ outLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let out = out, let outLen = outLen else { return ztBadArgument }
    guard bytes.count <= outLen.pointee else {
        outLen.pointee = bytes.count
        return ztBufferTooSmall
    }
    bytes.copyBytes(to: out, count: bytes.count)
    outLen.pointee = bytes.count
    return ztOk
}

private func ztKey(_ blob: UnsafePointer<UInt8>?, _ len: Int) -> SecureEnclave.P256.Signing.PrivateKey? {
    guard let blob = blob, len > 0 else { return nil }
    return try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: Data(bytes: blob, count: len))
}

@_cdecl("zt_se_available")
public func zt_se_available() -> Int32 {
    return SecureEnclave.isAvailable ? 1 : 0
}

@_cdecl("zt_se_create")
public func zt_se_create(
    _ outBlob: UnsafeMutablePointer<UInt8>?, _ outBlobLen: UnsafeMutablePointer<Int>?,
    _ outPub: UnsafeMutablePointer<UInt8>?, _ outPubLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard outBlob != nil, outBlobLen != nil, outPub != nil, outPubLen != nil else {
        return ztBadArgument
    }
    guard SecureEnclave.isAvailable else { return ztUnavailable }
    guard let key = try? SecureEnclave.P256.Signing.PrivateKey() else { return ztCreateFailed }
    let pub = key.publicKey.x963Representation
    // Check both buffers before writing either, so a failure leaves the outputs untouched.
    guard key.dataRepresentation.count <= outBlobLen!.pointee, pub.count <= outPubLen!.pointee
    else {
        outBlobLen!.pointee = key.dataRepresentation.count
        outPubLen!.pointee = pub.count
        return ztBufferTooSmall
    }
    let rc = ztCopy(key.dataRepresentation, outBlob, outBlobLen)
    return rc != ztOk ? rc : ztCopy(pub, outPub, outPubLen)
}

@_cdecl("zt_se_public")
public func zt_se_public(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ outPub: UnsafeMutablePointer<UInt8>?, _ outPubLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let key = ztKey(blob, blobLen) else { return ztBadBlob }
    return ztCopy(key.publicKey.x963Representation, outPub, outPubLen)
}

@_cdecl("zt_se_sign")
public func zt_se_sign(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ outSig: UnsafeMutablePointer<UInt8>?, _ outSigLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard msgLen >= 0, msg != nil || msgLen == 0 else { return ztBadArgument }
    guard let key = ztKey(blob, blobLen) else { return ztBadBlob }
    let message = msg.map { Data(bytes: $0, count: msgLen) } ?? Data()
    guard let signature = try? key.signature(for: message) else { return ztSignFailed }
    return ztCopy(signature.derRepresentation, outSig, outSigLen)
}
