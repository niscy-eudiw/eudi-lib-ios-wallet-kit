#if openid4vp
import Foundation
import OpenID4VP
import struct OpenID4VP.ClaimPath
import Testing
@testable import EudiWalletKit

// Distinct DCQL queries from public plans EHc5pwooAkPX5 and cGg1bfTQntq0x.
// This checks selection only. Signing and response delivery require live plans.
struct OidfWalletDcqlTests {
    enum Scenario: String, CaseIterable {
        case baseline = "happy-flow"
        case reduced = "fewer-claims-than-available"
        case unspecified = "no-claims-in-dcql-query"
        case optional = "optional-credential-set"
        case required = "negative-test-required-non-matching-credential"
    }

    @Test(arguments: ["sd_jwt_vc", "iso_mdl"], Scenario.allCases)
    func resolve(format: String, scenario: Scenario) throws {
        let url = try #require(Bundle.module.url(forResource: "oidf-wallet-dcql", withExtension: "json"))
        let queries = try JSONDecoder().decode([String: DCQL].self, from: Data(contentsOf: url))
        let query = try #require(queries["\(format)-\(scenario.rawValue)"])
        let pid: [ClaimPath] = [.claim("family_name"), .claim("given_name")]
        let mdl = ["document_number", "birth_date"].map {
            ClaimPath([.claim(name: "org.iso.18013.5.1"), .claim(name: $0)])
        }
        let wallet = DefaultDcqlQueryable(
            credentials: ["pid": ("urn:eudi:pid:1", .sdjwt), "mdl": ("org.iso.18013.5.1.mDL", .cbor)],
            claimPaths: ["pid": pid, "mdl": mdl]
        )
        if scenario == .required {
            #expect(throws: WalletError.self) {
                try OpenId4VpUtils.resolveDcql(query, queryable: wallet)
            }
            return
        }
        let choices = try OpenId4VpUtils.resolveDcql(query, queryable: wallet).values.flatMap { $0 }
        #expect(choices.count == 1)
        let selection = try #require(choices.first)
        #expect(selection.credentialId == (format == "iso_mdl" ? "mdl" : "pid"))
        #expect(selection.queryId.value == "my_credential")
        let available = format == "iso_mdl" ? mdl : pid
        let count = scenario == .unspecified ? 0 : (scenario == .reduced ? 1 : 2)
        #expect(selection.claimQueries.map(\.path) == Array(available.prefix(count)))
    }
}
#endif
