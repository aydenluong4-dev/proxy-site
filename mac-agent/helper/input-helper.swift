// Reads one JSON command per line on stdin and injects mouse/keyboard/scroll events with CoreGraphics.
// Requires the parent app to be granted Accessibility permission (System Settings > Privacy & Security).
import Foundation
import CoreGraphics
import ApplicationServices

setvbuf(stdout, nil, _IONBF, 0)
guard let source = CGEventSource(stateID: .hidSystemState) else {
    FileHandle.standardError.write("no event source\n".data(using: .utf8)!)
    exit(1)
}

var pos = CGPoint.zero
var heldButtons = Set<Int>()
var heldKeys = Set<Int>()

func cgFlags(_ f: Int) -> CGEventFlags {
    var r: CGEventFlags = []
    if f & 1 != 0 { r.insert(.maskShift) }
    if f & 2 != 0 { r.insert(.maskControl) }
    if f & 4 != 0 { r.insert(.maskAlternate) }
    if f & 8 != 0 { r.insert(.maskCommand) }
    return r
}
func button(_ b: Int) -> CGMouseButton { b == 2 ? .right : (b == 1 ? .center : .left) }
func downType(_ b: Int) -> CGEventType { b == 2 ? .rightMouseDown : (b == 1 ? .otherMouseDown : .leftMouseDown) }
func upType(_ b: Int) -> CGEventType { b == 2 ? .rightMouseUp : (b == 1 ? .otherMouseUp : .leftMouseUp) }
func dragType(_ b: Int) -> CGEventType { b == 2 ? .rightMouseDragged : (b == 1 ? .otherMouseDragged : .leftMouseDragged) }
func num(_ v: Any?) -> Double { (v as? NSNumber)?.doubleValue ?? 0 }
func post(_ e: CGEvent?) { e?.post(tap: .cghidEventTap) }

func releaseAll() {
    for b in heldButtons { post(CGEvent(mouseEventSource: source, mouseType: upType(b), mouseCursorPosition: pos, mouseButton: button(b))) }
    for k in heldKeys { post(CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(k), keyDown: false)) }
    heldButtons.removeAll()
    heldKeys.removeAll()
}

func handle(_ c: [String: Any]) {
    guard let k = c["k"] as? String else { return }
    switch k {
    case "mm":
        pos = CGPoint(x: num(c["x"]), y: num(c["y"]))
        let b = heldButtons.first
        let t: CGEventType = (b == nil) ? .mouseMoved : dragType(b!)
        post(CGEvent(mouseEventSource: source, mouseType: t, mouseCursorPosition: pos, mouseButton: button(b ?? 0)))
    case "md", "mu":
        pos = CGPoint(x: num(c["x"]), y: num(c["y"]))
        let b = Int(num(c["b"]))
        let down = (k == "md")
        if down { heldButtons.insert(b) } else { heldButtons.remove(b) }
        let e = CGEvent(mouseEventSource: source, mouseType: down ? downType(b) : upType(b), mouseCursorPosition: pos, mouseButton: button(b))
        e?.setIntegerValueField(.mouseEventClickState, value: Int64(max(1, Int(num(c["n"])))))
        post(e)
    case "wh":
        // Browser deltaY > 0 means "scroll down"; CoreGraphics wheel1 > 0 means "scroll up", hence the negation.
        let e = CGEvent(scrollWheelEvent2Source: source, units: .pixel, wheelCount: 2,
                        wheel1: Int32(-num(c["dy"])), wheel2: Int32(-num(c["dx"])), wheel3: 0)
        post(e)
    case "kd", "ku":
        let code = Int(num(c["c"]))
        let down = (k == "kd")
        if let e = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(code), keyDown: down) {
            e.flags = cgFlags(Int(num(c["f"])))
            post(e)
        }
        if down { heldKeys.insert(code) } else { heldKeys.remove(code) }
    case "text":
        for ch in (c["s"] as? String ?? "") {
            var u = Array(String(ch).utf16)
            for down in [true, false] {
                let e = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: down)
                e?.flags = []
                e?.keyboardSetUnicodeString(stringLength: u.count, unicodeString: &u)
                post(e)
            }
        }
    case "reset":
        releaseAll()
    default:
        break
    }
}

if !AXIsProcessTrusted() {
    FileHandle.standardError.write("warning: Accessibility permission not granted; input will be ignored by macOS\n".data(using: .utf8)!)
}
while let line = readLine() {
    guard let data = line.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
    handle(obj)
}
releaseAll()
