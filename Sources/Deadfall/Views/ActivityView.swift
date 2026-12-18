import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct ActivityView: View {
    @Environment(AppModel.self) private var model
    @State private var includeNetwork = true
    @State private var selected: Incident?
    @State private var message: String?
    @State private var expanded = false

    private var events: [ActivityTimeline.Event] {
        let protection = model.protection
        let rows = protection.incidents.lazy.filter { $0.action != "repeat" && $0.date != .distantPast && protection.resolutions[$0.id] != "drill" }
            .prefix(300).map { item -> ActivityTimeline.Event in
                var linked = Set(item.family?.map(\.exe) ?? [])
                if let parent = item.responsible?.exe, !parent.hasPrefix("/System/"), parent != "/sbin/launchd" { linked.insert(parent) }
                linked.remove(item.exe)
                return .init(id: item.id, date: item.date, path: item.exe, title: item.title,
                             category: .init(rule: item.rule), outcome: .init(protection.resolutions[item.id] ?? item.action),
                             critical: item.level == .critical, related: linked)
            }
        var output = Array(rows)
        if includeNetwork {
            for signal in model.audits.history where !signal.listening {
                output.append(.init(id: "network-" + signal.id, date: signal.last, path: signal.path,
                                    title: "\(signal.process) • \(signal.what)", category: .connection, outcome: .observed))
            }
        }
        return output.sorted { $0.date > $1.date }
    }

    var body: some View {
        let all = events
        Page(title: "Security timeline", subtitle: "Recent catches and last-seen connections. Priority uses severity, failed containment and related activity within two minutes. Matching paths can belong to different processes.") {
            HStack {
                Toggle("Include network observations", isOn: $includeNetwork).toggleStyle(.switch)
                Spacer()
                Button("Save redacted report…") { save(all) }.buttonStyle(.outlined).disabled(all.isEmpty)
            }
            Text("The JSON report uses relative minutes and numbered programs. It omits paths, names, commands, addresses, titles and exact times. Nothing is uploaded.")
                .font(.callout).foregroundStyle(.secondary)
            if let message { Text(message) }
            if all.isEmpty { Text("No activity to review.") }
            ForEach(Array(all.prefix(expanded ? all.count : 40))) { event in
                if event.category == .connection {
                    Label(event.date.formatted(date: .abbreviated, time: .standard) + " • " + event.title, systemImage: "network")
                        .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                } else {
                    ActivityCard(event: event, context: ActivityTimeline.context(for: event, among: all)) {
                        selected = model.protection.incidents.first { $0.id == event.id }
                    }
                }
            }
            if !expanded && all.count > 40 {
                Button("Show all \(all.count) observations") { expanded = true }.buttonStyle(.outlined)
            }
        }.sheet(item: $selected) { incident in CatchView(incident: incident) }
    }

    private func save(_ events: [ActivityTimeline.Event]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "Deadfall-report.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ActivityTimeline.report(events).write(to: url, options: .atomic)
            message = "Saved \(events.count) redacted observations."
        } catch { message = error.localizedDescription }
    }
}

private struct ActivityCard: View {
    let event: ActivityTimeline.Event
    let context: ActivityTimeline.Context
    let open: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(event.date.formatted(date: .abbreviated, time: .standard) + " • " + event.outcome.rawValue)
                .font(.callout).foregroundStyle(.secondary)
            Text(event.title).font(.headline)
            if !event.path.isEmpty { Text(event.path).font(.caption).textSelection(.enabled) }
            Text(context.explanation).foregroundStyle(context.highPriority ? Palette.rust : Palette.ink)
            Text(event.category.advice)
            Button("Review catch", action: open).buttonStyle(.outlined)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14).panel(seed: 45)
    }
}
