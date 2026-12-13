#if os(macOS)
import BaoBuddyCore
import Foundation
import XCTest
@testable import BaoBuddyHelper

private actor PendingAccess {
    var delivered: [Bool] = []
    var cancelled = false
    var started = false

    func handle(_ line: String) async -> String? {
        started = true
        do {
            try await Task.sleep(for: .seconds(5))
        } catch {
            cancelled = Task.isCancelled
        }
        return "late reply"
    }

    func finish(_ didDeliver: Bool) { delivered.append(didDeliver) }
}

final class AgentSessionTests: XCTestCase {
    func testClientCancellationAndDisconnectDiscardLateApprovals() async throws {
        for disconnect in [false, true] {
            let pending = PendingAccess()
            let session = MCPLineSession(handle: { await pending.handle($0) },
                                         finishReview: { await pending.finish($0) })
            await session.receive(#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"baobuddy_request_access","arguments":{"why":"report"}}}"#)
            for _ in 0..<100 {
                if await pending.started { break }
                try await Task.sleep(for: .milliseconds(5))
            }
            let started = await pending.started
            XCTAssertTrue(started)
            await session.receive(#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"b"}}"#)
            let early = await pending.cancelled
            XCTAssertFalse(early)
            if disconnect {
                await session.disconnect()
            } else {
                await session.receive(#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a"}}"#)
                for _ in 0..<100 {
                    if await !pending.delivered.isEmpty { break }
                    try await Task.sleep(for: .milliseconds(5))
                }
            }
            let delivered = await pending.delivered
            let cancelled = await pending.cancelled
            XCTAssertTrue(cancelled)
            XCTAssertEqual(delivered, [false])
        }
    }

    func testFailedReplyTriggersCleanupEvenBeforeInputDisconnects() async throws {
        let pending = PendingAccess()
        let pipe = Pipe()
        try pipe.fileHandleForWriting.close()
        let session = MCPLineSession(output: pipe.fileHandleForWriting, handle: { _ in "ready" },
                                     finishReview: { await pending.finish($0) })
        await session.receive(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"baobuddy_request_access"}}"#)
        for _ in 0..<100 {
            if await !pending.delivered.isEmpty { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        let delivered = await pending.delivered
        XCTAssertEqual(delivered, [false])
    }

    func testReviewShowsRawPoliciesAndServerAlongsideTheSuppliedReason() throws {
        var profile = BaoDemo.makeProfile(remoteTarget: false)
        profile.id = "review"
        profile.openbao.address = "https://issuer.example:8200"
        profile.openbao.grantPolicies = [
            BaoBuddyPolicy(name: "report-read", label: "Reporting", elevated: false, defaultSelected: true)
        ]
        profile.openbao.auditPolicy = .init()
        let grant = GrantRequest(target: .mac, hours: 1, customPolicies: ["report-read"], why: "Check staging")
        let request = try AgentAccessRequest(profile: profile, grant: grant)
        let rendered = AgentReview.description(request)
        for value in ["issuer.example", "report-read", "Check staging", request.id.uuidString, "This Mac"] {
            XCTAssertTrue(rendered.contains(value))
        }
    }
}
#endif
