"""Reuse the build44 replay with the stricter no-unlocked-delete expectation."""
from pathlib import Path
src = Path(__file__).resolve().parents[1] / 'build44/RecoveryUT.py'
suite = src.read_text().replace("func cleanupBeforeQuit()", "func cleanupBeforeQuit(expected:")
needle = 'fixture = (here / "RecoveryUT.swift").read_text()'
assert suite.count(needle) == 1
extra = r'''
assert fixture.count("Memory.removals == removed + 1") == 2
fixture = fixture.replace("Memory.removals == removed + 1", "Memory.removals == removed")
fixture = fixture.replace("enum Shell {", """
enum Handoff48 {
    static var current: String? = "A"
    static func stopTicket() -> String? { current }
    static let pending = "pending"
    static func absent(_ path: String) -> Bool { true }
}
enum Shell {
    static func stopAsAdmin(_ request: String?) -> CommandResult {
        precondition(request == "A")
        return runAsAdmin(script: "stop")
    }
""")
fixture = fixture.replace("        matrix()", """        matrix()
        let isolated = Model()
        let mark = URL(fileURLWithPath: Probe44.guiMarker)
        Memory.files[mark] = .pending
        isolated.phase = .checkingStatus
        isolated.refreshEnvironment(loadKey: false)
        precondition(isolated.phase == .needsDisconnect && isolated.lastResidual44 == [.pendingCore])
        NSAlert.onDisplay = { Handoff48.current = "B" }
        let prompt = QuitFixture(model: isolated)
        precondition(prompt.run() == .terminateCancel && Shell.count == 0)
        NSAlert.onDisplay = nil
        Handoff48.current = nil
        isolated.refreshEnvironment(loadKey: false)
        precondition(isolated.lastResidual44 == [.cleanupUnknown])
        precondition(prompt.run() == .terminateCancel && Shell.count == 0)
        Handoff48.current = "A"
        precondition(prompt.run() == .terminateCancel && Shell.count == 1)
        NSAlert.shown = 0
        Shell.count = 0
        Memory.files.removeValue(forKey: mark)
        print("marker only, quit alert generation switch, unknown and confirmed stop passed")
""")
'''
exec(compile(suite.replace(needle, needle + extra), str(src), 'exec'), {'__file__': str(src)})
