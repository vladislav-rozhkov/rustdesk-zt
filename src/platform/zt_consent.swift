import Foundation
import LocalAuthentication

// C ABI for the local confirmation (src/platform/zt_consent.rs). Returns 1 when the person
// verified, 0 when they declined, -1 when no prompt could be shown; then out_msg holds a
// NUL-terminated reason. Blocks until the person answers.
private func ztConsentMessage(_ text: String, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int) {
    guard let out = out, cap > 0 else { return }
    let bytes = Array(text.utf8.prefix(cap - 1))
    for (i, b) in bytes.enumerated() { out[i] = b }
    out[bytes.count] = 0
}

@_cdecl("zt_consent_confirm")
public func zt_consent_confirm(
    _ reason: UnsafePointer<CChar>?, _ outMsg: UnsafeMutablePointer<UInt8>?, _ outMsgLen: Int
) -> Int32 {
    let text = reason.map { String(cString: $0) } ?? ""
    let context = LAContext()
    var probe: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &probe) else {
        ztConsentMessage(probe?.localizedDescription ?? "authentication is not available", outMsg, outMsgLen)
        return -1
    }
    let done = DispatchSemaphore(value: 0)
    var code: Int32 = 0
    var message = ""
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: text) { ok, error in
        if ok {
            code = 1
        } else if let e = error as? LAError {
            switch e.code {
            case .userCancel, .authenticationFailed, .appCancel, .systemCancel, .userFallback:
                code = 0
            default:
                code = -1
                message = e.localizedDescription
            }
        } else {
            code = -1
            message = error?.localizedDescription ?? "authentication failed"
        }
        done.signal()
    }
    done.wait()
    if code < 0 { ztConsentMessage(message, outMsg, outMsgLen) }
    return code
}
