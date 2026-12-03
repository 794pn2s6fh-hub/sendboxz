import SwiftUI
import UIKit
import Darwin

var pipe = Pipe()
var sema = DispatchSemaphore(value: 0)

@main
struct sendboxzApp: App {
    init() {
        setvbuf(stdout, nil, _IONBF, 0)
        dup2(pipe.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
