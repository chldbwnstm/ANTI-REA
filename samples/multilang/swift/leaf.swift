// Synthetic fixed-width arithmetic for the Apple Silicon C ABI route.
@_cdecl("swift_invoice")
public func swift_invoice(_ units: UInt64, _ cost: UInt64) -> UInt64 {
    (units &* cost) &+ 49
}
