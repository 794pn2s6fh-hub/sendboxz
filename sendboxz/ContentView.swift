import SwiftUI
import PartyUI
import FirmwareDirs
import UIKit
import Darwin

private struct EngineProgress: Decodable {
    let finished: Bool
}

private struct ScanResult: Decodable {
    let directories: [String]?
    let files: [String]?
    let error: String?
}

struct ContentView: View {
    @State private var isProcessing = false

    private var runFooter: AttributedString {
        var prefix = AttributedString("Powered by ")
        prefix.foregroundColor = .secondary

        var cve = AttributedString("CVE-2026-112706")
        cve.foregroundColor = Color.accentColor
        cve.link = URL(string: "https://github.com/MchinaMd57764/CVE-2026-112706-CoreMedia-fd-leak")

        var middle = AttributedString(". You can read paths by using ")
        middle.foregroundColor = .secondary

        var tool = AttributedString("this tool")
        tool.foregroundColor = Color.accentColor
        tool.link = URL(string: "https://github.com/ceoca69/wwdxwd/releases/tag/v1.0")

        var suffix = AttributedString(".")
        suffix.foregroundColor = .secondary

        return prefix + cve + middle + tool + suffix
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LogView()
                        .modifier(TerminalPlatter())
                } header: {
                    HeaderLabel("Logs", symbol: "terminal")
                }

                Section {
                    Button(action: startChain) {
                        Text(isProcessing ? "Processing…" : "Run")
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                    }
                    .disabled(isProcessing)
                } header: {
                    HeaderLabel("Actions", symbol: "bolt.fill")
                } footer: {
                    Text(runFooter)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("sendboxz")
            .navigationBarTitleDisplayMode(.large)
        }
    }

    private func startChain() {
        guard !isProcessing else { return }

        let version = UIDevice.current.systemVersion
        guard let build = sysctlString("kern.osversion"),
              let productType = sysctlString("hw.machine") else {
            log("[!] Unable to read kern.osversion or hw.machine")
            return
        }

        guard isSupportedOS(version: version, build: build) else {
            log("[!] Unsupported iOS version/build: \(version) (\(build))")
            return
        }

        isProcessing = true
        log("[*] iOS: \(version)")
        log("[*] Build: \(build)")
        log("[*] Device: \(productType)")

        Task { @MainActor in
            await runChain(build: build, productType: productType)
        }
    }

    @MainActor
    private func runChain(build: String, productType: String) async {
        log("[1/2] Processing…")
        FirmwareDirs.GoFirmwaredirsResetProgressForScan()

        let scanTask = Task.detached(priority: .userInitiated) {
            FirmwareDirs.GoFirmwaredirsScanDirectories(build, productType, "/")
        }

        while true {
            let snapshotJSON = FirmwareDirs.GoFirmwaredirsProgressSnapshot()
            if let data = snapshotJSON.data(using: .utf8),
               let snapshot = try? JSONDecoder().decode(EngineProgress.self, from: data),
               snapshot.finished {
                break
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }

        let json = await scanTask.value
        guard let data = json.data(using: .utf8),
              let result = try? JSONDecoder().decode(ScanResult.self, from: data) else {
            log("[!] Firmware path scan returned invalid data")
            isProcessing = false
            return
        }

        if let error = result.error, !error.isEmpty {
            log("[!] \(error)")
            isProcessing = false
            return
        }

        log("[1/2] Done.")
        log("[2/2] Processing…")

        let directories = result.directories ?? []
        let files = result.files ?? []
        let successfulPaths = await Task.detached(priority: .userInitiated) {
            var readable: [String] = []
            readable.reserveCapacity(directories.count + files.count)

            for path in directories {
                if (try? CoreMediaPathReader.verifyReadable(path: path, isDirectory: true)) != nil {
                    readable.append(path)
                }
            }

            for path in files {
                if (try? CoreMediaPathReader.verifyReadable(path: path, isDirectory: false)) != nil {
                    readable.append(path)
                }
            }

            return readable
        }.value

        log("[2/2] Done.")
        for path in successfulPaths {
            log(path)
        }
        isProcessing = false
    }

    private func isSupportedOS(version: String, build: String) -> Bool {
        let components = version.split(separator: ".").compactMap { Int($0) }
        guard let major = components.first else { return false }

        if major == 26 {
            return true
        }

        guard major == 27 else { return false }
        let minor = components.count > 1 ? components[1] : 0
        if minor < 3 { return true }
        if minor == 3 { return build == "24C5037i" }
        return false
    }

    @MainActor
    private func log(_ message: String) {
        print(message)
    }
}

private func sysctlString(_ name: String) -> String? {
    var size = 0
    guard name.withCString({ sysctlbyname($0, nil, &size, nil, 0) }) == 0, size > 0 else {
        return nil
    }
    var value = [CChar](repeating: 0, count: size)
    let result = name.withCString { key in
        value.withUnsafeMutableBufferPointer { buffer in
            sysctlbyname(key, buffer.baseAddress, &size, nil, 0)
        }
    }
    guard result == 0 else { return nil }
    return String(cString: value)
}
