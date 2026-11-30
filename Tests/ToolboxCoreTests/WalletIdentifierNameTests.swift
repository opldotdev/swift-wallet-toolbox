import XCTest
import ToolboxCore

/// The basket, label and tag rule storage and the permission classifier share.
final class WalletIdentifierNameTests: XCTestCase {
    func test_trimsJavaScriptWhitespaceAndLowercases() {
        XCTAssertEqual(WalletIdentifierName.normalized("  Default\n"), "default")
        XCTAssertEqual(WalletIdentifierName.normalized("\u{FEFF}P Color X\u{3000}"), "p color x")
        XCTAssertEqual(WalletIdentifierName.normalized("ADMIN basket"), "admin basket")
    }

    /// `trim` keeps NEXT LINE and ZERO WIDTH SPACE, so they stay part of the name.
    func test_keepsWhatJavaScriptTrimKeeps() {
        XCTAssertEqual(WalletIdentifierName.normalized("\u{85}x"), "\u{85}x")
        XCTAssertEqual(WalletIdentifierName.normalized("\u{200B}x"), "\u{200B}x")
    }

    func test_finalSigmaAsJavaScriptLowersIt() {
        XCTAssertEqual(WalletIdentifierName.normalized("ΟΔΟΣ"), "οδος")
    }
}
