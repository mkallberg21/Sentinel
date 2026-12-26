import XCTest
@testable import SentinelKit

/// Milestone 3 and 4A sign-off on iPhone code: against a K6-hosted test institution (its
/// beacon service, the Sentinel service and an oblivious relay, run by
/// scripts/pilot-test-env.py --serve on the CI Mac), a call the institution placed shows
/// CONFIRMED in Verify caller, a spoofed call from the same number shows NOT CONFIRMED, and
/// the institution cannot tell which customer downloaded its beacon. The same check as
/// Android's PilotInstitutionOnDeviceTest. CI sets SENTINEL_PILOT_ENV (for the Simulator,
/// TEST_RUNNER_SENTINEL_PILOT_ENV); without it this test is skipped, and CI fails if it was.
final class PilotInstitutionTests: XCTestCase {
    private func http(_ url: String, method: String = "GET", body: [String: Any]? = nil, bearer: String? = nil) async throws -> Data {
        var r = URLRequest(url: URL(string: url)!, timeoutInterval: 10)
        r.httpMethod = method
        if let bearer { r.setValue("Bearer \(bearer)", forHTTPHeaderField: "authorization") }
        if let body {
            r.httpBody = try JSONSerialization.data(withJSONObject: body)
            r.setValue("application/json", forHTTPHeaderField: "content-type")
        }
        let (d, resp) = try await URLSession.shared.data(for: r)
        XCTAssertEqual((resp as? HTTPURLResponse)?.statusCode, 200, "\(method) \(url)")
        return d
    }

    private func object(_ d: Data) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: d) as? [String: Any])
    }

    func testARealCallIsConfirmedAndASpoofedOneIsNot() async throws {
        guard let envUrl = ProcessInfo.processInfo.environment["SENTINEL_PILOT_ENV"] else {
            throw XCTSkip("no pilot test environment")
        }
        let env = try object(try await http("\(envUrl)/env.json"))
        let inst = try XCTUnwrap(env["institution"] as? String)
        let number = try XCTUnwrap(env["number"] as? String)
        let bank = try XCTUnwrap(env["bank"] as? String)
        let desk = try XCTUnwrap(env["desk_key"] as? String)
        let dialer = try XCTUnwrap(env["dialer_key"] as? String)
        let root = String(decoding: try JSONSerialization.data(withJSONObject: try XCTUnwrap(env["root"])), as: UTF8.self)

        func service(_ engine: SentinelEngine?, _ name: String) -> SentinelService {
            let s = SentinelService(engine: engine,
                                    defaults: UserDefaults(suiteName: "sentinel-test-pilot-\(name)-\(UUID().uuidString)")!,
                                    secrets: KeychainStore(service: "sentinel-test-pilot-\(name)-\(UUID().uuidString)"))
            s.relay = env["service"] as? String ?? ""
            s.oblivious = env["oblivious"] as? String ?? ""
            return s
        }

        // the registry comes from the service through the oblivious relay; the root key is
        // given here (a production app has it built in)
        let (status, registry) = try await service(nil, "registry").call("GET", "/v1/registry")
        XCTAssertEqual(status, 200)

        // the institution enrolls two customers and its dialer records a call to the first
        let linkA = try object(try await http("\(bank)/v1/enroll", method: "POST", body: ["customer_ref": "ios-A"], bearer: desk))["enrollment_uri"] as? String
        let linkB = try object(try await http("\(bank)/v1/enroll", method: "POST", body: ["customer_ref": "ios-B"], bearer: desk))["enrollment_uri"] as? String
        let rec = try object(try await http("\(bank)/v1/contacts", method: "POST",
                                            body: ["customer_ref": "ios-A", "channel": "call", "origin": number], bearer: dialer))
        XCTAssertEqual(rec["recorded"] as? Bool, true)

        // each phone: the app's own Verify caller, which fetches the beacon through the service
        func phone(_ link: String?, _ name: String) async throws -> [String: Any] {
            let e = try SentinelEngine(rootJson: root, registryJson: registry, modeName: "balanced", now: Sentinel.now())
            XCTAssertEqual(try e.enrollFromUri(uri: try XCTUnwrap(link)), inst)
            return try await service(e, name).verifyCaller(number: number, claimed: "", enrolled: [inst])
        }
        let a = try await phone(linkA, "A")
        let b = try await phone(linkB, "B")
        print("SENTINEL pilot sign-off (iOS): real call \(a["result"] ?? "") (\(a["headline"] ?? ""))")
        print("SENTINEL pilot sign-off (iOS): spoofed call \(b["result"] ?? "") (\(b["headline"] ?? ""))")
        XCTAssertEqual(a["result"] as? String, "confirmed", "the institution's real call")
        XCTAssertEqual(b["result"] as? String, "not-confirmed", "a spoofed call from the same number")

        // what the institution saw: the Sentinel service fetching its beacon, nothing about either phone
        let seen = try XCTUnwrap(try JSONSerialization.jsonObject(with: try await http("\(envUrl)/seen.json")) as? [Any])
        XCTAssertTrue((1...2).contains(seen.count), "the institution saw \(seen.count) downloads")
        let flat = String(decoding: try JSONSerialization.data(withJSONObject: seen), as: UTF8.self).lowercased()
        for leak in ["ios-a", "ios-b", "forwarded", "x-real-ip", "cookie", "authorization", "cfnetwork", "darwin"] {
            XCTAssertFalse(flat.contains(leak), "\(leak) in what the institution saw: \(flat)")
        }
        print("SENTINEL pilot sign-off (iOS): the institution saw \(seen.count) beacon download(s), none naming a phone or customer")
    }
}
