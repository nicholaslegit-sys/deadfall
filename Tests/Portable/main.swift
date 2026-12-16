import Foundation

let complete = ScanCoverage()
let partial = ScanCoverage(unavailableYARA: true)
precondition(!complete.incomplete && complete.notes.isEmpty)
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: nil) == "Coverage unknown")
precondition(ScanCoverage.result(threats: 1, files: 3, coverage: partial) == "1 threat detected")
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: partial) == "Scan incomplete")
precondition(ScanCoverage.result(threats: 0, files: 0, coverage: complete) == "No eligible files")
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: complete) == "No threats detected")
for item in [partial, ScanCoverage(unavailableClam: true), ScanCoverage(accessErrors: 1),
             ScanCoverage(missedYARA: 1), ScanCoverage(missedClam: 1)] {
    let copy = try JSONDecoder().decode(ScanCoverage.self, from: JSONEncoder().encode(item))
    precondition(copy == item && copy.incomplete && copy.notes.count == 1)
}
let limited = ScanCoverage(cloud: 1, large: 2, hashOnly: 3)
precondition(limited.notes.count == 3 && !limited.incomplete)
precondition(MonitorMode(response: "ask", learning: true) == .learning)
precondition(MonitorMode(response: "end", learning: true) == .learning)
precondition(MonitorMode(response: "askThenEnd", learning: false) == .timed)
precondition(MonitorMode(response: "alert", learning: false) == .alert)
precondition(MonitorMode(response: nil, learning: false) == .unknown)
print("Coverage and response mode checks passed.")
