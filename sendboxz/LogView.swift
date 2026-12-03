import SwiftUI
import UIKit
import UniformTypeIdentifiers
import PartyUI

private let sendboxzWelcomeLog = "[*] sendboxz v1.0\n"

struct LogView: View {
    @State private var log: String = sendboxzWelcomeLog

    var body: some View {
        GeometryReader { geometry in
            ScrollViewReader { proxy in
                ZStack(alignment: .topTrailing) {
                    ScrollView(showsIndicators: false) {
                        Text(log)
                            .font(.system(size: 10, weight: .regular, design: .monospaced))
                            .multilineTextAlignment(.leading)
                            .environment(\.layoutDirection, .leftToRight)
                            .padding(.top, 14)

                        Spacer()
                            .id(0)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

                    logActions
                        .padding(.top, 12)
                        .padding(.trailing, -3)
                        .zIndex(1)
                }
                .frame(width: geometry.size.width, height: geometry.size.height)
                .onAppear {
                    pipe.fileHandleForReading.readabilityHandler = { fileHandle in
                        let data = fileHandle.availableData
                        if data.isEmpty {
                            fileHandle.readabilityHandler = nil
                            sema.signal()
                        } else if let chunk = String(data: data, encoding: .utf8) {
                            DispatchQueue.main.async {
                                log.append(chunk)
                                proxy.scrollTo(0)
                            }
                        }
                    }
                }
            }
        }
    }

    private func copyLogsAsTextDocument() {
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sendboxz-logs-\(UUID().uuidString).txt")

        do {
            try Data(log.utf8).write(to: fileURL, options: .atomic)

            let provider = NSItemProvider()
            provider.suggestedName = "sendboxz-logs.txt"
            provider.registerFileRepresentation(
                forTypeIdentifier: UTType.plainText.identifier,
                fileOptions: [],
                visibility: .all
            ) { completion in
                completion(fileURL, false, nil)
                return nil
            }

            UIPasteboard.general.setItemProviders(
                [provider],
                localOnly: false,
                expirationDate: nil
            )
        } catch {
            log.append("\n[!] Failed to create log document: \(error.localizedDescription)\n")
        }
    }

    private var logActions: some View {
        HStack(spacing: 0) {
            Button {
                copyLogsAsTextDocument()
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.system(size: 18, weight: .regular))
                    .foregroundStyle(.primary)
                    .frame(width: 38, height: 34)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Copy Logs")

            Button {
                log = sendboxzWelcomeLog
            } label: {
                Image(systemName: "trash")
                    .font(.system(size: 18, weight: .regular))
                    .foregroundStyle(.red)
                    .frame(width: 38, height: 34)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Clear Logs")
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 3)
        .glassEffect(.regular.interactive(), in: Capsule())
    }
}
