import Foundation
import CoreFoundation
import Darwin

/// Uses one retained CoreMedia bytestream XPC connection for every path probe.
/// The session implementation follows Erosion's shared CoreMedia reader.
enum CoreMediaPathReader {
    private static let sessionLock = NSRecursiveLock()
    private static var reusableSession: CoreMediaSession?
    private static var sharedSessionPermanentlyFailed = false

    static func verifyReadable(path: String, isDirectory: Bool) throws {
        let normalized = URL(fileURLWithPath: path).standardizedFileURL.path
        guard normalized.hasPrefix("/"),
              !normalized.split(separator: "/").contains("..") else {
            throw CoreMediaReaderError.invalidPath
        }

        sessionLock.lock()
        defer { sessionLock.unlock() }

        guard !sharedSessionPermanentlyFailed else {
            throw CoreMediaReaderError.connectionInterrupted(normalized)
        }

        if reusableSession == nil {
            do {
                reusableSession = try CoreMediaSession()
            } catch {
                sharedSessionPermanentlyFailed = true
                throw error
            }
        }

        guard let session = reusableSession else {
            sharedSessionPermanentlyFailed = true
            throw CoreMediaReaderError.xpcUnavailable
        }

        do {
            try session.verifyReadable(path: normalized, isDirectory: isDirectory)
        } catch {
            if let readerError = error as? CoreMediaReaderError,
               readerError.isConnectionFailure {
                sharedSessionPermanentlyFailed = true
            }
            throw error
        }
    }

    private enum CoreMediaReaderError: LocalizedError {
        case invalidPath
        case coreMediaUnavailable
        case xpcUnavailable
        case memoryOriginHandshakeFailed
        case connectionInterrupted(String)
        case couldNotOpenPath(String)
        case notDirectory(String)
        case notRegularFile(String)
        case readFailed(String)

        var isConnectionFailure: Bool {
            switch self {
            case .connectionInterrupted, .xpcUnavailable, .memoryOriginHandshakeFailed, .coreMediaUnavailable:
                return true
            default:
                return false
            }
        }

        var errorDescription: String? {
            switch self {
            case .invalidPath:
                return "The path must be absolute and cannot contain '..'."
            case .coreMediaUnavailable:
                return "CoreMedia could not be loaded or a required symbol is unavailable."
            case .xpcUnavailable:
                return "The CoreMedia bytestream XPC service is unavailable."
            case .memoryOriginHandshakeFailed:
                return "The CoreMedia memory-origin handshake could not be established."
            case .connectionInterrupted(let path):
                return "The CoreMedia XPC connection was interrupted while opening \(path)."
            case .couldNotOpenPath(let path):
                return "CoreMedia could not open \(path)."
            case .notDirectory(let path):
                return "\(path) is not a readable directory."
            case .notRegularFile(let path):
                return "\(path) is not a regular file."
            case .readFailed(let path):
                return "Could not read \(path)."
            }
        }
    }

    private final class CoreMediaSession {
        private typealias FBasic = @convention(c) (UInt32, UInt64, UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Int32
        private typealias FBegin = @convention(c) (UnsafeMutableRawPointer?) -> Int32
        private typealias FComplete = @convention(c) (OpaquePointer?, UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Int32
        private typealias FRecipient = @convention(c) (OpaquePointer?, UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Int32
        private typealias FSetURL = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>, UnsafeRawPointer?) -> Int32
        private typealias FConnectionCreate = @convention(c) (UnsafePointer<CChar>, UnsafeMutableRawPointer?, UInt64) -> UnsafeMutableRawPointer?
        private typealias FSetEventHandler = @convention(c) (UnsafeMutableRawPointer?, AnyObject) -> Void
        private typealias FResume = @convention(c) (UnsafeMutableRawPointer?) -> Void
        private typealias FCancel = @convention(c) (UnsafeMutableRawPointer?) -> Void
        private typealias FSendReply = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?, UnsafeMutableRawPointer?, AnyObject) -> Void
        private typealias FGetValue = @convention(c) (OpaquePointer?, UnsafePointer<CChar>) -> OpaquePointer?
        private typealias FGetUInt64 = @convention(c) (OpaquePointer?, UnsafePointer<CChar>) -> UInt64
        private typealias FSetUInt64 = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>, UInt64) -> Void
        private typealias FDupFD = @convention(c) (OpaquePointer?, UnsafePointer<CChar>) -> Int32
        private typealias FGetType = @convention(c) (OpaquePointer?) -> OpaquePointer?
        private typealias FTypeName = @convention(c) (OpaquePointer?) -> UnsafePointer<CChar>?
        private typealias FRetain = @convention(c) (OpaquePointer?) -> Void
        private typealias FRelease = @convention(c) (OpaquePointer?) -> Void

        private let coreMediaHandle: UnsafeMutableRawPointer
        private let connection: UnsafeMutableRawPointer
        private let fBasic: FBasic
        private let fBegin: FBegin
        private let fComplete: FComplete
        private let fRecipient: FRecipient
        private let fSetURL: FSetURL
        private let fSetEventHandler: FSetEventHandler
        private let fResume: FResume
        private let fCancel: FCancel
        private let fSendReply: FSendReply
        private let fGetValue: FGetValue
        private let fGetUInt64: FGetUInt64
        private let fSetUInt64: FSetUInt64
        private let fDupFD: FDupFD
        private let fGetType: FGetType
        private let fTypeName: FTypeName
        private let fRetain: FRetain
        private let fRelease: FRelease

        private var memoryRecipient: UnsafeMutableRawPointer?
        private var memoryOrigin: UnsafeMutableRawPointer?
        private let interruptionStateLock = NSLock()
        private var connectionWasInterrupted = false

        private final class ReplyState {
            let lock = NSLock()
            var timedOut = false
            var completed = false
            var reply: OpaquePointer?
            var replyType = "?"
        }

        init() throws {
            guard let coreMedia = dlopen(
                "/System/Library/Frameworks/CoreMedia.framework/CoreMedia",
                RTLD_NOW | RTLD_LOCAL
            ) else {
                throw CoreMediaReaderError.coreMediaUnavailable
            }

            let rtld = UnsafeMutableRawPointer(bitPattern: -2)
            guard
                let pBasic = dlsym(coreMedia, "FigXPCCreateBasicMessage"),
                let pBegin = dlsym(coreMedia, "FigMemoryOriginBeginEstablishingMemoryRecipientByFillingInXPCMessage1"),
                let pComplete = dlsym(coreMedia, "FigMemoryOriginCompleteEstablishingMemoryRecipientUsingXPCMessage2"),
                let pRecipient = dlsym(coreMedia, "FigMemoryRecipientCreateWithXPCMessage1AndUpdateXPCMessage2"),
                let pSetURL = dlsym(coreMedia, "FigXPCMessageSetCFURL"),
                let pConnectionCreate = dlsym(rtld, "xpc_connection_create_mach_service"),
                let pSetEventHandler = dlsym(rtld, "xpc_connection_set_event_handler"),
                let pResume = dlsym(rtld, "xpc_connection_resume"),
                let pCancel = dlsym(rtld, "xpc_connection_cancel"),
                let pSendReply = dlsym(rtld, "xpc_connection_send_message_with_reply"),
                let pGetValue = dlsym(rtld, "xpc_dictionary_get_value"),
                let pGetUInt64 = dlsym(rtld, "xpc_dictionary_get_uint64"),
                let pSetUInt64 = dlsym(rtld, "xpc_dictionary_set_uint64"),
                let pDupFD = dlsym(rtld, "xpc_dictionary_dup_fd"),
                let pGetType = dlsym(rtld, "xpc_get_type"),
                let pTypeName = dlsym(rtld, "xpc_type_get_name"),
                let pRetain = dlsym(rtld, "xpc_retain"),
                let pRelease = dlsym(rtld, "xpc_release")
            else {
                dlclose(coreMedia)
                throw CoreMediaReaderError.coreMediaUnavailable
            }

            guard let newConnection = "com.apple.coremedia.mediaplaybackd.bytestream.xpc".withCString({
                unsafeBitCast(pConnectionCreate, to: FConnectionCreate.self)($0, nil, 0)
            }) else {
                dlclose(coreMedia)
                throw CoreMediaReaderError.xpcUnavailable
            }

            self.coreMediaHandle = coreMedia
            self.connection = newConnection
            self.fBasic = unsafeBitCast(pBasic, to: FBasic.self)
            self.fBegin = unsafeBitCast(pBegin, to: FBegin.self)
            self.fComplete = unsafeBitCast(pComplete, to: FComplete.self)
            self.fRecipient = unsafeBitCast(pRecipient, to: FRecipient.self)
            self.fSetURL = unsafeBitCast(pSetURL, to: FSetURL.self)
            self.fSetEventHandler = unsafeBitCast(pSetEventHandler, to: FSetEventHandler.self)
            self.fResume = unsafeBitCast(pResume, to: FResume.self)
            self.fCancel = unsafeBitCast(pCancel, to: FCancel.self)
            self.fSendReply = unsafeBitCast(pSendReply, to: FSendReply.self)
            self.fGetValue = unsafeBitCast(pGetValue, to: FGetValue.self)
            self.fGetUInt64 = unsafeBitCast(pGetUInt64, to: FGetUInt64.self)
            self.fSetUInt64 = unsafeBitCast(pSetUInt64, to: FSetUInt64.self)
            self.fDupFD = unsafeBitCast(pDupFD, to: FDupFD.self)
            self.fGetType = unsafeBitCast(pGetType, to: FGetType.self)
            self.fTypeName = unsafeBitCast(pTypeName, to: FTypeName.self)
            self.fRetain = unsafeBitCast(pRetain, to: FRetain.self)
            self.fRelease = unsafeBitCast(pRelease, to: FRelease.self)

            let eventHandler: @convention(block) (UnsafeMutableRawPointer?) -> Void = { [weak self] event in
                guard let self, let event else { return }
                if self.typeName(OpaquePointer(event)) == "error" {
                    self.interruptionStateLock.lock()
                    self.connectionWasInterrupted = true
                    self.interruptionStateLock.unlock()
                }
            }
            self.fSetEventHandler(self.connection, eventHandler as AnyObject)
            self.fResume(self.connection)

            do {
                try establishMemoryOrigin()
            } catch {
                releaseFigReference(memoryOrigin)
                releaseFigReference(memoryRecipient)
                memoryOrigin = nil
                memoryRecipient = nil
                self.fCancel(self.connection)
                self.fRelease(OpaquePointer(self.connection))
                dlclose(coreMedia)
                throw error
            }
        }

        deinit {
            releaseFigReference(memoryOrigin)
            releaseFigReference(memoryRecipient)
            fCancel(connection)
            fRelease(OpaquePointer(connection))
            dlclose(coreMediaHandle)
        }

        private func releaseFigReference(_ pointer: UnsafeMutableRawPointer?) {
            guard let pointer else { return }
            Unmanaged<CFTypeRef>.fromOpaque(pointer).release()
        }

        private var isTransportInterrupted: Bool {
            interruptionStateLock.lock()
            defer { interruptionStateLock.unlock() }
            return connectionWasInterrupted
        }

        private func typeName(_ object: OpaquePointer?) -> String {
            guard let object, let type = fGetType(object), let name = fTypeName(type) else { return "?" }
            return String(cString: name)
        }

        private func send(_ message: UnsafeMutableRawPointer?) -> (OpaquePointer?, String) {
            guard let message else { return (nil, "nil") }
            guard !isTransportInterrupted else { return (nil, "connection-error") }
            let semaphore = DispatchSemaphore(value: 0)
            let state = ReplyState()
            let replyHandler: @convention(block) (UnsafeMutableRawPointer?) -> Void = { object in
                var receivedType = "?"
                var retainedReply: OpaquePointer?
                if let object {
                    receivedType = self.typeName(OpaquePointer(object))
                    if receivedType == "dictionary" || receivedType == "error" {
                        self.fRetain(OpaquePointer(object))
                        retainedReply = OpaquePointer(object)
                    }
                }

                state.lock.lock()
                if state.timedOut {
                    state.lock.unlock()
                    if let retainedReply { self.fRelease(retainedReply) }
                } else {
                    state.reply = retainedReply
                    state.replyType = receivedType
                    state.completed = true
                    state.lock.unlock()
                }
                semaphore.signal()
            }

            fSendReply(connection, message, nil, replyHandler as AnyObject)
            let waitResult = semaphore.wait(timeout: .now() + 8)

            state.lock.lock()
            if waitResult == .success || state.completed {
                let result = (state.reply, state.replyType)
                state.reply = nil
                state.lock.unlock()
                return result
            }

            state.timedOut = true
            state.lock.unlock()
            fCancel(connection)
            return (nil, "timeout-8s")
        }

        private func establishMemoryOrigin() throws {
            var rp2Ready = false
            var handshakeReady = false

            var rp1Message: UnsafeMutableRawPointer?
            if fBasic(0x2e727031, 0, &rp1Message) == 0, let message1 = rp1Message {
                let (reply1, replyType1) = send(message1)
                fRelease(OpaquePointer(message1))
                if let reply1, replyType1 == "dictionary" {
                    var rp2Message: UnsafeMutableRawPointer?
                    if fBasic(0x2e727032, 0, &rp2Message) == 0, let message2 = rp2Message {
                        let recipientStatus = "mconf".withCString {
                            fRecipient(reply1, message2, $0, &memoryRecipient)
                        }
                        if recipientStatus == 0, memoryRecipient != nil {
                            let (reply2, replyType2) = send(message2)
                            rp2Ready = replyType2 == "dictionary" && reply2 != nil
                            if let reply2 { fRelease(reply2) }
                        }
                        fRelease(OpaquePointer(message2))
                    }
                    fRelease(reply1)
                }
            }

            if rp2Ready {
                var originMessage: UnsafeMutableRawPointer?
                if fBasic(0x2e6f7267, 0, &originMessage) == 0, let message = originMessage {
                    if fBegin(message) == 0 {
                        let (originReply, originReplyType) = send(message)
                        if let originReply {
                            if originReplyType == "dictionary" {
                                let status = fComplete(originReply, &memoryOrigin)
                                handshakeReady = status == 0 && memoryOrigin != nil
                            }
                            fRelease(originReply)
                        }
                    }
                    fRelease(OpaquePointer(message))
                }
            }

            guard handshakeReady else {
                throw CoreMediaReaderError.memoryOriginHandshakeFailed
            }
        }

        private func openDescriptor(for path: String, isDirectory: Bool = false) throws -> Int32 {
            let fileURL = URL(fileURLWithPath: path, isDirectory: isDirectory) as CFURL
            var message: UnsafeMutableRawPointer?
            guard fBasic(0x4375726c, 0, &message) == 0, let message else {
                throw CoreMediaReaderError.couldNotOpenPath(path)
            }
            _ = fSetURL(message, "CreationURL", Unmanaged.passUnretained(fileURL).toOpaque())
            fSetUInt64(message, "FileOpenOptions", 0)
            let (reply, replyType) = send(message)
            fRelease(OpaquePointer(message))

            guard replyType == "dictionary", let reply else {
                if let reply { fRelease(reply) }
                if replyType == "timeout-8s" || replyType == "connection-error"
                    || isTransportInterrupted || (reply == nil && replyType == "?") {
                    throw CoreMediaReaderError.connectionInterrupted(path)
                }
                throw CoreMediaReaderError.couldNotOpenPath(path)
            }
            guard let details = "ByteStreamDetails".withCString({ fGetValue(reply, $0) }) else {
                fRelease(reply)
                throw CoreMediaReaderError.couldNotOpenPath(path)
            }

            let objectID = "ObjectID".withCString { fGetUInt64(details, $0) }
            let fileDescriptor = "FileDescriptor".withCString { fDupFD(details, $0) }

            var closeMessage: UnsafeMutableRawPointer?
            if fBasic(0x646f6f6d, objectID, &closeMessage) == 0, let closeMessage {
                let (closeReply, closeReplyType) = send(closeMessage)
                if let closeReply { fRelease(closeReply) }
                fRelease(OpaquePointer(closeMessage))
                if closeReplyType == "timeout-8s" || closeReplyType == "connection-error" || isTransportInterrupted {
                    if fileDescriptor >= 0 { close(fileDescriptor) }
                    fRelease(reply)
                    throw CoreMediaReaderError.connectionInterrupted(path)
                }
            }
            fRelease(reply)

            guard fileDescriptor >= 0 else {
                throw CoreMediaReaderError.couldNotOpenPath(path)
            }
            return fileDescriptor
        }

        func verifyReadable(path: String, isDirectory: Bool) throws {
            if isDirectory {
                let fd = try openDescriptor(for: path, isDirectory: true)
                guard let directory = fdopendir(fd) else {
                    close(fd)
                    throw CoreMediaReaderError.notDirectory(path)
                }
                defer { closedir(directory) }

                while true {
                    errno = 0
                    guard readdir(directory) != nil else {
                        if errno != 0 { throw CoreMediaReaderError.readFailed(path) }
                        break
                    }
                }
                return
            }

            let fd = try openDescriptor(for: path)
            defer { close(fd) }

            var fileStat = stat()
            guard fstat(fd, &fileStat) == 0 else {
                throw CoreMediaReaderError.readFailed(path)
            }
            guard (fileStat.st_mode & mode_t(Darwin.S_IFMT)) == mode_t(Darwin.S_IFREG) else {
                throw CoreMediaReaderError.notRegularFile(path)
            }

            let size = fileStat.st_size
            guard size >= 0 else { throw CoreMediaReaderError.readFailed(path) }
            var offset: off_t = 0
            let chunkSize = 64 * 1024
            while offset < size {
                var buffer = [UInt8](repeating: 0, count: Int(min(off_t(chunkSize), size - offset)))
                let count = pread(fd, &buffer, buffer.count, offset)
                if count < 0 {
                    if errno == EINTR { continue }
                    throw CoreMediaReaderError.readFailed(path)
                }
                if count == 0 { throw CoreMediaReaderError.readFailed(path) }
                offset += off_t(count)
            }
        }
    }
}
