import Foundation
import XCTest
@testable import BaoBuddyCore

final class AgencyGrantTests: XCTestCase {
    private let readLink = "baobuddy://grant?profile=Agency&target=remote&r=HOURS%3D1%20WHY%3Dlab-ops%3A%20agency%20gr-0123456789abcdef01234567%3A%20Check%20health"
    private let writeLink = "baobuddy://grant?profile=Agency&target=remote&r=HOURS%3D12%20WRITE%3D1%20WHY%3Dlab-ops%3A%20agency%20gr-0123456789abcdef01234567%3A%20Check%20health"
    private let why = "lab-ops: agency gr-0123456789abcdef01234567: Check health"

    private var profile: BaoProfile {
        BaoProfile(
            id: "ops", version: 1, name: "Agency",
            openbao: .init(
                address: "https://bao.example", caPEM: "",
                jwtAuth: .init(mount: "jwt-ops", role: "approver", issuer: "test", audience: "test", subject: "operator"),
                tokenRoles: .init(mac: "local", t3: "remote"),
                policies: .init(read: "lab-read", write: "lab-write"),
                maxHours: 12, keys: [], ssh: .init(role: "", hosts: []), githubAppItem: ""
            ),
            t3Granter: .init(name: "Receiver", host: "ops.example", hostKey: "ssh-ed25519 fixture")
        )
    }

    private func review(_ link: String, on saved: [BaoProfile]? = nil) throws -> GrantRequest {
        let url = try XCTUnwrap(URL(string: link))
        return try GrantRequest.reviewLink(url, profiles: saved ?? [profile], active: profile).1
    }

    func testAgencyReadAndWriteThroughMockIssuerLookupAndV1Receiver() async throws {
        for write in [false, true] {
            let grant = try review(write ? writeLink : readLink)
            let agency = try XCTUnwrap(grant.agency)
            let canonical = (write ? "HOURS=12 WRITE=1" : "HOURS=1") + " WHY=" + why
            let expected = write ? ["lab-read", "lab-write"] : ["lab-read"]
            let seconds = (write ? 12 : 1) * 3600
            XCTAssertEqual(agency.workspace, "lab-ops")
            XCTAssertEqual(agency.requestID, "gr-0123456789abcdef01234567")
            XCTAssertEqual(agency.reason, "Check health")
            XCTAssertEqual(grant.canonicalText, canonical)
            XCTAssertEqual(grant.isElevated(profile: profile), write)
            XCTAssertTrue(grant.summary(profile: profile).contains("Agency workspace lab-ops"))
            XCTAssertTrue(grant.summary(profile: profile).contains(why))

            var issued: [String: Any] = [:]
            let transport = MockHTTPTransport { request in
                switch request.url?.path {
                case "/v1/auth/jwt-ops/login":
                    return (200, Data(#"{"auth":{"client_token":"s.fixture-login"}}"#.utf8))
                case "/v1/auth/token/create/remote":
                    let data = try XCTUnwrap(request.httpBody)
                    issued = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
                    XCTAssertEqual(issued["policies"] as? [String], expected)
                    XCTAssertEqual(issued["ttl"] as? String, "\(seconds)s")
                    let meta = try XCTUnwrap(issued["meta"] as? [String: String])
                    XCTAssertEqual(meta["on"], "remote")
                    XCTAssertEqual(meta["scope"], canonical)
                    XCTAssertEqual(meta["why"], self.why)
                    let response = grantResponse(request, token: "s.fixture-remote")
                    // Exercise an omitted echo as well as the full auth.metadata response.
                    guard write else { return response }
                    var json = try XCTUnwrap(JSONSerialization.jsonObject(with: response.1) as? [String: [String: Any]])
                    json["auth"]?["metadata"] = meta
                    return (200, try JSONSerialization.data(withJSONObject: json))
                case "/v1/auth/token/lookup-self":
                    XCTFail("The approver must never authenticate with the IP-bound child token")
                    return (403, Data())
                case "/v1/auth/token/revoke-self":
                    return (204, Data())
                default:
                    XCTFail("Unexpected request to \(request.url?.path ?? "")")
                    return (400, Data())
                }
            }
            let client = OpenBaoClient(baseURL: try XCTUnwrap(URL(string: profile.openbao.address)), transport: transport)
            let receiver = MockT3Granter()
            let orchestrator = GrantOrchestrator(
                profile: profile, signer: EphemeralP256Signer(), openbao: client, t3Granter: receiver,
                via: write ? "mac" : "app", organizationPolicy: .empty, onRemoteGrantMinted: { _, _ in }
            )
            let outcome = try await orchestrator.execute(grant)
            XCTAssertNil(outcome.mintedToken)
            XCTAssertEqual(outcome.effectiveTTLSeconds, seconds)
            let payload = try XCTUnwrap(receiver.installedPayload)
            XCTAssertEqual(try payload.encoded(), "s.fixture-remote\n\n\n")
            XCTAssertFalse(transport.requests.contains { $0.value(forHTTPHeaderField: "X-Vault-Token") == payload.token })

            // Only the receiving gateway sees a successful child lookup. Its
            // mock issuer returns the exact meta map captured at token creation.
            let gatewayTransport = MockHTTPTransport { request in
                XCTAssertEqual(request.url?.path, "/v1/auth/token/lookup-self")
                XCTAssertEqual(request.value(forHTTPHeaderField: "X-Vault-Token"), payload.token)
                var stored = issued
                stored["ttl"] = seconds
                stored["orphan"] = true
                stored["renewable"] = false
                stored["policies"] = (write ? ["default"] : []) + (issued["policies"] as? [String] ?? [])
                return (200, try JSONSerialization.data(withJSONObject: ["data": stored]))
            }
            let gateway = OpenBaoClient(baseURL: try XCTUnwrap(URL(string: profile.openbao.address)), transport: gatewayTransport)
            let lookup = try await gateway.lookupSelf(token: payload.token)
            XCTAssertEqual(lookup.destination, "remote")
            XCTAssertEqual(lookup.scope, canonical)
            XCTAssertEqual(lookup.why, why)
            XCTAssertEqual(lookup.policies.filter { $0 != "default" }, expected)
            XCTAssertTrue(lookup.isNonrenewableOrphan)
            XCTAssertEqual(lookup.ttlSeconds, seconds)
        }
    }

    func testAgencyRejectsMismatchBeforeDeliveryAndRollsBack() async throws {
        let grant = try review(readLink)
        let receiver = MockT3Granter()
        let transport = MockHTTPTransport { request in
            switch request.url?.path {
            case "/v1/auth/jwt-ops/login":
                return (200, Data(#"{"auth":{"client_token":"s.login"}}"#.utf8))
            case "/v1/auth/token/create/remote":
                let response = grantResponse(request, token: "s.fixture")
                var json = try XCTUnwrap(JSONSerialization.jsonObject(with: response.1) as? [String: [String: Any]])
                json["auth"]?["metadata"] = ["on": "remote", "why": self.why + " altered", "scope": grant.canonicalText]
                return (200, try JSONSerialization.data(withJSONObject: json))
            case "/v1/auth/token/revoke", "/v1/auth/token/revoke-self":
                return (204, Data())
            default:
                XCTFail("Unexpected issuer request")
                return (400, Data())
            }
        }
        let orchestrator = GrantOrchestrator(
            profile: profile, signer: EphemeralP256Signer(),
            openbao: OpenBaoClient(baseURL: try XCTUnwrap(URL(string: profile.openbao.address)), transport: transport),
            t3Granter: receiver, via: "app", organizationPolicy: .empty, onRemoteGrantMinted: { _, _ in }
        )
        await XCTAssertThrowsErrorAsync(try await orchestrator.execute(grant))
        XCTAssertNil(receiver.installed)
        XCTAssertEqual(transport.requests.suffix(2).map { $0.url?.lastPathComponent }, ["revoke", "revoke-self"])
    }

    func testAgencyRejectsOverbroadOrInconsistentMintResponse() throws {
        let grant = try review(readLink)
        let agency = try XCTUnwrap(grant.agency)
        func verify(_ policies: [String] = ["lab-read"], destination: String = "remote", scope: String? = nil) throws {
            try agency.verifyMint(.init(
                token: "s.fixture", accessor: "fixture", policies: ["lab-read"], renewable: false, orphan: true,
                leaseDurationSeconds: 3600, effectivePolicies: policies,
                metadata: ["on": destination, "scope": scope ?? grant.canonicalText, "why": why]
            ))
        }
        XCTAssertNoThrow(try verify(["default", "lab-read"]))
        XCTAssertThrowsError(try verify(["lab-read", "lab-write"]))
        XCTAssertThrowsError(try verify(["default"]))
        XCTAssertThrowsError(try verify(["lab-read", "extra"]))
        XCTAssertThrowsError(try verify(destination: "local"))
        XCTAssertThrowsError(try verify(scope: "HOURS=1"))
        let ascii = try review(readLink + "%20K")
        let differentBytes = ascii.why.replacingOccurrences(of: " K", with: " \u{212A}")
        let echo = MintedToken(token: "s.fixture", accessor: "fixture", policies: ["lab-read"], renewable: false,
                               orphan: true, leaseDurationSeconds: 3600,
                               metadata: ["on": "remote", "scope": ascii.canonicalText, "why": differentBytes])
        XCTAssertThrowsError(try ascii.agency?.verifyMint(echo))
    }

    func testAgencyRejectsAmbiguousLinksRetargetingAndScopeChanges() throws {
        for (field, replacement) in [
            ("baobuddy:", "baogrant:"), ("//grant?", "//user@grant?"), ("//grant?", "//grant:22?"),
            ("//grant?", "//grant/path?"), ("profile=Agency&", ""), ("profile=Agency", "profile_id=ops"),
            ("target=remote&", ""), ("target=remote", "target=local"), ("target=remote", "target=t3"),
            ("HOURS%3D1", "HOURS%3D0"), ("HOURS%3D1", "HOURS%3D13"), ("HOURS%3D1", "HOURS%3D01"),
            ("HOURS%3D1", "HOURS%3D1.5"), ("HOURS%3D1", "HOURS%3D2%20HOURS%3D1"),
            ("%20WHY", "%20WRITE%3D0%20WHY"), ("%20WHY", "%20PUSH%3D1%20WHY"),
            ("%20WHY", "%20KEYS%3Dall%20WHY"), ("%20WHY", "%20WRITE%3D1%20WRITE%3D1%20WHY"),
            ("lab-ops", "-lab"), ("lab-ops", "Lab"), ("lab-ops", "lab-"), ("lab-ops", "lab.ops"),
            ("lab-ops", String(repeating: "a", count: 64)), ("agency", "Agency"),
            ("gr-0", "gr-"), ("gr-0", "gr-00"), ("abcdef", "abcdeF"), ("abcdef", "zzzzzz"),
            ("Check%20health", ""), ("Check%20health", "%20"), ("Check%20health", "Check%0Ahealth"),
            ("Check%20health", "Check%20%20health"), ("Check%20health", "Check%26health"),
            ("Check%20health", "Check%2520health"), ("Check%20health", "Check%C3%A9health")
        ] {
            let changed = readLink.replacingOccurrences(of: field, with: replacement)
            XCTAssertThrowsError(try review(changed), changed)
        }
        for suffix in ["&target=local", "&target=remote", "&profile=Agency", "&profile_id=ops",
                       "&remote_target=Receiver", "&r=HOURS%3D1", "&extra=1", "#other", "%20", "%20WRITE%3D1"] {
            XCTAssertThrowsError(try review(readLink + suffix), suffix)
        }
        var other = profile
        other.id = "home"
        other.name = "Home"
        XCTAssertThrowsError(try review(readLink.replacingOccurrences(of: "Agency", with: "Home"), on: [other, profile]))
        XCTAssertThrowsError(try review(readLink, on: []))
        XCTAssertThrowsError(try review(readLink, on: [profile, profile]))
        XCTAssertThrowsError(try review("baobuddy://grant?profile=Agency&target=remote&r=HOURS%3D1"))
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "HOURS=1 WHY=\(why)", target: .mac, profile: other))
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "HOURS=1 WHY=Check health", target: .mac, profile: other))
    }

    func testAgencyReasonAndWorkspaceBoundariesAreLossless() throws {
        let longest = writeLink + String(repeating: "a", count: 120 - why.utf8.count)
        XCTAssertEqual(try review(longest).why.utf8.count, 120)
        XCTAssertThrowsError(try review(longest + "a"))
        for name in ["a", "0", String(repeating: "a", count: 63)] {
            let link = readLink.replacingOccurrences(of: "lab-ops", with: name)
            XCTAssertEqual(try review(link).agency?.workspace, name)
        }
        let punctuation = "%20%23OPS-12%20%28a%2Bb%29%3A%20%2Fstatus"
        XCTAssertEqual(try review(readLink + punctuation).agency?.reason, "Check health #OPS-12 (a+b): /status")
    }

    func testSiteLinksRequirePinnedProfileAndExactPolicyMapping() throws {
        var site = profile
        site.name = "Agency-staging"
        site.openbao.policies.read = "apps-read"
        site.openbao.policies.write = "apps-deploy"
        let read = readLink.replacingOccurrences(of: "profile=Agency", with: "profile=Agency-staging")
        let write = writeLink.replacingOccurrences(of: "profile=Agency", with: "profile=Agency-staging")
        let mapping = "&v=2&read=apps-read"
        let valid = write + mapping + "&write=apps-deploy"
        XCTAssertEqual(try review(read + mapping, on: [site]).openBaoPolicies(profile: site), ["apps-read"])
        let approved = try review(valid, on: [site])
        XCTAssertEqual(approved.openBaoPolicies(profile: site), ["apps-read", "apps-deploy"])
        for link in [read, write + mapping, read + mapping + "&write=apps-deploy", valid + "&read=apps-read",
                     valid.replacingOccurrences(of: "apps-deploy", with: "admin"),
                     valid.replacingOccurrences(of: "v=2", with: "v=3"), writeLink + mapping] {
            XCTAssertThrowsError(try review(link, on: [site]), link)
        }
        var changed = site
        changed.openbao.policies.write = "root"
        XCTAssertThrowsError(try approved.agency?.checkSavedProfile(in: [changed]))
        XCTAssertFalse(AgencyGrant.acceptsPolicies(changed, write: true))
        changed.openbao.policies.write = "apps-read"
        XCTAssertFalse(AgencyGrant.acceptsPolicies(changed, write: true))
        for name in ["Agency-", "Agency-us-", "Agency-A", "Agency-a.b", "agency-staging", "Agency-" + String(repeating: "x", count: 33)] {
            XCTAssertFalse(AgencyGrant.isProfileName(name))
        }
    }

    func testAgencyRejectsIncompatibleSavedProfiles() throws {
        let changes: [(inout BaoProfile) -> Void] = [
            { $0.remoteTargets = [] }, { $0.remoteTargets[0].hostKey = "" },
            { $0.remoteTargets.append(.init(host: "other.example", hostKey: "ssh-ed25519 other")) },
            { $0.openbao.grantPolicies = [.init(name: "lab-read", defaultSelected: true)] },
            { $0.openbao.policies.read = "lab-write" }, { $0.openbao.policies.write = "" },
            { $0.openbao.policies.write = "admin" }, { $0.openbao.maxHours = 1 }
        ]
        for change in changes {
            var changed = profile
            change(&changed)
            XCTAssertThrowsError(try review(writeLink, on: [changed]))
        }
        var swapped = profile
        swapped.openbao.policies.read = "lab-write"
        XCTAssertThrowsError(try review(readLink, on: [swapped]))
    }

    func testAgencyApprovalCannotBecomeLocalDirectOrChangeAfterReview() async throws {
        let original = try review(readLink)
        let changes: [(inout GrantRequest) -> Void] = [
            { $0.target = .mac }, { $0.hours = 2 }, { $0.why += " edited" }, { $0.write = true },
            { $0.keys = ["extra"] }, { $0.sshHosts = ["extra"] }, { $0.push = true },
            { $0.customPolicies = ["lab-write"] }, { $0.agentID = UUID() }, { $0.bundle = "other" }
        ]
        for change in changes {
            var changed = original
            change(&changed)
            XCTAssertThrowsError(try changed.validate(against: profile))
        }
        var changed = profile
        changed.remoteTargets[0].hostKey += " changed"
        XCTAssertThrowsError(try original.validate(against: changed))
        XCTAssertThrowsError(try original.agency?.checkSavedProfile(in: [changed]))
        let transport = MockHTTPTransport { _ in XCTFail("No issuer request allowed"); return (400, Data()) }
        let orchestrator = GrantOrchestrator(
            profile: profile, signer: EphemeralP256Signer(),
            openbao: OpenBaoClient(baseURL: try XCTUnwrap(URL(string: profile.openbao.address)), transport: transport),
            via: "app", organizationPolicy: .empty
        )
        await XCTAssertThrowsErrorAsync(try await orchestrator.mintDirectToken(original))
        XCTAssertTrue(transport.requests.isEmpty)
    }
}
