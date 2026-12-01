import Foundation
import XCTest
@testable import BaoBuddyCore

final class ScopedTofuTests: XCTestCase {
    func testGeneratedTofuProjectCarriesTheScopedSettings() throws {
        let profile = scopedTestProfile(mutate: { $0.ssh.commands = .required; $0.bundles = [$0.bundles[1]] })
        let spec = BaoTofuDeploymentSpec.from(profile: profile, devicePEM: "")
        let files = BaoTofuBuilder.generate(spec)
        let tfvars = try XCTUnwrap(files["terraform.tfvars"])
        let main = try XCTUnwrap(files["main.tf"])
        let outputs = try XCTUnwrap(files["outputs.tf"])
        let variables = try XCTUnwrap(files["variables.tf"])

        XCTAssertTrue(tfvars.contains(#"grant_policy_patterns = ["item-*"]"#), tfvars)
        XCTAssertTrue(tfvars.contains(#"no_secrets_policy     = "item-none-granted""#))
        XCTAssertTrue(tfvars.contains(#"ssh_commands          = "required""#))
        XCTAssertTrue(tfvars.contains(#"write = "unifi-iac-write""#))
        XCTAssertTrue(tfvars.contains(#"group = "Lab""#))
        XCTAssertTrue(tfvars.contains(#"path = "lab/unifi-iac""#))
        XCTAssertTrue(tfvars.contains(#"id = "read-db""#))
        XCTAssertTrue(tfvars.contains(#"principal = "ops-docker""#))

        // The token role allows the write variants and the no-secrets policy, plus the globs.
        XCTAssertTrue(main.contains("allowed_policies       = local.role_policies[each.key]"))
        XCTAssertTrue(main.contains("allowed_policies_glob  = var.grant_policy_patterns"))
        XCTAssertTrue(main.contains("c.write if c.write != \"\""))
        XCTAssertTrue(main.contains("var.no_secrets_policy != \"\" ? [var.no_secrets_policy] : []"))

        // The exported profile carries them.
        for key in ["group = c.group", "write = c.write", "path = c.path", "grant_policy_patterns = var.grant_policy_patterns",
                    "no_secrets_policy = var.no_secrets_policy", "bundles = var.bundles", "commands = var.ssh_commands"] {
            XCTAssertTrue(outputs.contains(key), "outputs.tf should contain \(key)")
        }
        for name in ["grant_catalog", "grant_policy_patterns", "no_secrets_policy", "bundles", "ssh_commands", "ssh_hosts"] {
            XCTAssertTrue(variables.contains("variable \"\(name)\""), name)
        }
    }

    func testTofuVarsEscapeAwkwardCatalogText() throws {
        var profile = scopedTestProfile()
        profile.openbao.grantPolicies[0].label = "say \"hi\" ${x}"
        let tfvars = try XCTUnwrap(BaoTofuBuilder.generate(BaoTofuDeploymentSpec.from(profile: profile))["terraform.tfvars"])
        XCTAssertTrue(tfvars.contains("label = \"say \\\"hi\\\" $${x}\""), tfvars)
    }
}
