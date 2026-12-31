import SwiftUI
import UIKit

struct ContentView: View {
    private enum Phase: Int {
        case idle = 0
        case kaslr = 1
        case exploit = 2
        case find = 3
        case remote = 4        // remotecall'ing... (1/3)
        case done = 5
        case failed = 6
        case remote2 = 7       // remotecall'ing... (2/3)
        case remote3 = 8       // remotecall'ing... (3/3)
    }

    @State private var phase: Phase = .idle
    @State private var labBusy = false
    @State private var labOutput = ""

    private var title: String {
        switch phase {
        case .idle: return "run 0x1Break overlay demo"
        case .failed: return "failed — reboot and try again"
        case .kaslr: return "defeating kASLR..."
        case .exploit: return "running exploit..."
        case .find: return "finding SpringBoard..."
        case .remote: return "remotecalling... (1/3)"
        case .remote2: return "remotecalling... (2/3)"
        case .remote3: return "remotecalling... (3/3)"
        case .done: return "done!"
        }
    }

    private var isEnabled: Bool {
        phase == .idle || phase == .done || phase == .failed
    }

    private var isBlue: Bool {
        phase == .idle || phase == .done
    }

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            Button(action: runLab) {
                Text(labBusy ? "lab: KASLR + KRW + recon..."
                             : "LAB: KRW recon (read-only)")
                    .foregroundColor(labBusy ? .primary : .green)
                    .multilineTextAlignment(.center)
            }
            .buttonStyle(.plain)
            .disabled(labBusy || phase != .idle)

            if !labOutput.isEmpty {
                ScrollView {
                    Text(labOutput)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 300)
                .padding(.horizontal, 12)
            }

            Button(action: run) {
                Text(title)
                    .foregroundColor(isBlue ? .blue : .primary)
                    .multilineTextAlignment(.center)
            }
            .buttonStyle(.plain)
            .disabled(!isEnabled || labBusy)
            if phase == .failed {
                Text(String(cString: DemoLastFailureText()))
                    .font(.footnote)
                    .foregroundColor(.red)
                    .multilineTextAlignment(.leading)
                    .textSelection(.enabled)
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
            }
            Spacer()
        }
        .navigationTitle("0x1Break")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if CommandLine.arguments.contains("--auto-run") {
                // Give the first frame a moment to render before starting.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    run()
                }
            }
        }
    }

    private func runLab() {
        guard !labBusy, phase == .idle else { return }
        labBusy = true
        labOutput = ""
        UIApplication.shared.isIdleTimerDisabled = true
        JBLabRun { summary in
            DispatchQueue.main.async {
                self.labOutput = summary
                self.labBusy = false
                UIApplication.shared.isIdleTimerDisabled = false
            }
        }
    }

    private func run() {
        guard isEnabled else { return }
        phase = .kaslr
        // Long exploit phases: keep the display from sleeping mid-run.
        UIApplication.shared.isIdleTimerDisabled = true
        RemoteCallRun { newPhase in
            DispatchQueue.main.async {
                if let mapped = Phase(rawValue: Int(newPhase.rawValue)) {
                    phase = mapped
                    if mapped == .failed {
                        UIApplication.shared.isIdleTimerDisabled = false
                        DemoUploadLogOTA()
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                            DemoUploadLogOTA()
                        }
                    } else if mapped == .done {
                        // Drop to the Home Screen so the SpringBoard overlay
                        // is what remains on screen, then exit the app.
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                            UIApplication.shared.perform(
                                NSSelectorFromString("suspend"))
                            DispatchQueue.main.asyncAfter(
                                deadline: .now() + 0.5) {
                                exit(0)
                            }
                        }
                    }
                }
            }
        }
    }
}
