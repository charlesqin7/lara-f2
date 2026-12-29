//
//  StatusBarLiveSection.swift
//  lara
//
//  Experimental SpringBoard-resident live overlay installer.
//  The actual timer, data collection and UIKit overlay live in
//  StatusBarLive.dylib after it is dlopen()ed inside SpringBoard.
//

import SwiftUI

struct StatusBarLiveSection: View {
    @EnvironmentObject private var mgr: laramgr
    @AppStorage("statusbarlive.selectedMode") private var selectedMode = 0
    @AppStorage("statusbarlive.logPath") private var logPath = ""
    @State private var busy = false
    @State private var message = ""
    @State private var logTail = ""

    private let modes: [(id: String, title: String)] = [
        ("probe", "Probe (dlopen + 1 Hz heartbeat)"),
        ("statbar", "StatBar (battery temp + free RAM)"),
        ("nsbar", "NSBar (network speed)"),
    ]

    private var sessionBroken: Bool {
        mgr.sbProc?.isBroken == true
    }

    var body: some View {
        Section {
            Picker("Mode", selection: $selectedMode) {
                ForEach(0..<modes.count, id: \.self) { index in
                    Text(modes[index].title).tag(index)
                }
            }
            .disabled(busy || !mgr.rcready)

            Button {
                install()
            } label: {
                HStack {
                    Text(busy ? "Working…" : "Install / Apply Mode")
                    Spacer()
                    if busy { ProgressView().controlSize(.small) }
                }
            }
            .disabled(busy || !mgr.rcready || sessionBroken)

            Button("Stop / Hide StatusBarLive") {
                stop()
            }
            .disabled(busy || !mgr.rcready || sessionBroken)

            Button("Read Log Tail") {
                readLogTail()
            }
            .disabled(busy || !mgr.rcready || sessionBroken || logPath.isEmpty)

            if !message.isEmpty {
                Text(message)
                    .font(.caption)
                    .foregroundColor(message.hasPrefix("OK") ? .secondary : .red)
                    .textSelection(.enabled)
            }

            if !logTail.isEmpty {
                ScrollView {
                    Text(logTail)
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(maxHeight: 180)
            }
        } header: {
            HeaderLabel(text: "StatusBarLive (experimental)", icon: "waveform.path.ecg.rectangle")
        } footer: {
            Text("Requires Run Exploit → Initialize System → Initialize RemoteCall. The installer stages a content-hashed dylib under SpringBoard's TMPDIR (falling back to /var/tmp) and dlopen()s it. Probe writes a 1 Hz heartbeat log; Read Log Tail fetches it through RemoteCall, so no Files/Filza access is needed. StatBar/NSBar draw a floating pill below the status bar and keep sampling while lara is backgrounded. Stop/Hide disables the overlay and sampling, but the loaded image and its 2 s config watcher remain until respring. Visibility across app switches and lock/unlock still needs iOS 27 device verification. If dlopen reports a code-signature error, the final IPA's staged dylib must be re-signed or an AMFI bypass is required.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    private func install() {
        guard !busy else { return }
        let mode = modes[selectedMode].id
        busy = true
        message = "Installing \(mode)…"
        logTail = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let result = StatusBarLiveInstall(mode)
            DispatchQueue.main.async {
                busy = false
                message = result
                if result.hasPrefix("OK"), let parsed = extractLogPath(from: result) {
                    logPath = parsed
                }
                mgr.logmsg("[SBL] \(result)")
            }
        }
    }

    private func stop() {
        guard !busy else { return }
        busy = true
        message = "Stopping…"
        logTail = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let result = StatusBarLiveStop()
            DispatchQueue.main.async {
                busy = false
                message = result
                mgr.logmsg("[SBL] \(result)")
            }
        }
    }

    private func readLogTail() {
        guard !busy, !logPath.isEmpty else { return }
        let path = logPath
        busy = true
        message = "Reading log tail…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = StatusBarLiveReadLogTail(path)
            DispatchQueue.main.async {
                busy = false
                logTail = result
                message = result.hasPrefix("OK") ? "" : result
                mgr.logmsg(result.hasPrefix("OK")
                           ? "[SBL] log tail refreshed"
                           : "[SBL] \(result)")
            }
        }
    }

    private func extractLogPath(from result: String) -> String? {
        for line in result.components(separatedBy: .newlines) {
            if line.hasPrefix("log: ") {
                let path = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                return path.isEmpty ? nil : path
            }
        }
        return nil
    }
}
