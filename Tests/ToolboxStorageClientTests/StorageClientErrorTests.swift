import Foundation
import XCTest
@testable import ToolboxStorageClient

/// A storage failure says which call failed and whether trying again can help.
final class StorageClientErrorTests: XCTestCase {

    func test_theDescriptionNamesTheCall() {
        XCTAssertEqual(
            StorageClientError.httpFailure(method: "createAction", statusCode: 400).localizedDescription,
            "The wallet storage server refused createAction (HTTP 400)."
        )
        XCTAssertEqual(
            StorageClientError.httpFailure(method: "createAction", statusCode: 503).localizedDescription,
            "The wallet storage server could not handle createAction (HTTP 503). Try again later."
        )
        XCTAssertEqual(
            StorageClientError.httpFailure(method: "listOutputs", statusCode: 429).localizedDescription,
            "The wallet storage server could not handle listOutputs (HTTP 429). Try again later."
        )
        XCTAssertEqual(
            StorageClientError.unreadableResponse(method: "listActions").localizedDescription,
            "The wallet storage server sent a reply to listActions that could not be read."
        )
    }

    func test_theMethodIsReadable() {
        XCTAssertEqual(StorageClientError.unreadableResponse(method: "a").method, "a")
        XCTAssertEqual(StorageClientError.httpFailure(method: "b", statusCode: 500).method, "b")
    }
}

/// A reply that could not be used is logged with its body, except a certificate listing's.
final class UnusableReplyLogTests: XCTestCase {
    func test_aCertificateListingsBodyIsNeverLogged() {
        let body = Array(#"{"jsonrpc":"2.0","id":1,"result":{"certificates":[{"fields":{"email":"secret"}}]}"#.utf8)
        let line = StorageClient.unusableReplyLine(
            method: "listCertificates", hostPath: "storage.example/", statusCode: 200,
            why: "no result member", body: body
        )
        XCTAssertFalse(line.contains("secret"), line)
        XCTAssertFalse(line.contains("certificates"), line)
        XCTAssertEqual(
            line,
            "storage listCertificates on storage.example/ answered HTTP 200 (no result member); "
                + "body: withheld (\(body.count) bytes)"
        )
    }

    func test_otherCallsKeepTheirBodyForDiagnosis() {
        let line = StorageClient.unusableReplyLine(
            method: "listOutputs", hostPath: "storage.example/", statusCode: 502,
            why: "not JSON", body: Array("Bad Gateway".utf8)
        )
        XCTAssertEqual(line, "storage listOutputs on storage.example/ answered HTTP 502 (not JSON); body: Bad Gateway")
    }
}
