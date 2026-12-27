import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

package struct Response: Sendable {
    package let status: Int
    package let body: Data

    package init(status: Int, body: Data = Data()) {
        self.status = status
        self.body = body
    }
}

package enum TransportError: Error {
    /// The request never left the device, so repeating it is safe.
    case notSent
    /// The issuer may have acted on the request.
    case unknownOutcome
}

package protocol Transport: Sendable {
    func send(_ request: URLRequest) async throws(TransportError) -> Response
}

/// Sends each request once, without cookies, caches, stored credentials or
/// redirects, and with limits on time and size.
package struct NetworkTransport: Transport {
    static let maximumBody = 65536
    let timeout: TimeInterval

    package init(timeout: TimeInterval = 10) { self.timeout = timeout }

    package func send(_ request: URLRequest) async throws(TransportError) -> Response {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        let exchange = Exchange()
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: configuration, delegate: exchange, delegateQueue: queue)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: request)
        let result = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                // Set before resume, so no callback can run earlier.
                exchange.continuation = continuation
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
        return try result.get()
    }
}

/// State of one request. The delegate queue is serial, which protects it.
private final class Exchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    var continuation: CheckedContinuation<Result<Response, TransportError>, Never>?
    private var body = Data()

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        body.append(data)
        if body.count > NetworkTransport.maximumBody { dataTask.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        if let error {
            finish(.failure(Self.classify(error)))
        } else if let response = task.response as? HTTPURLResponse, body.count <= NetworkTransport.maximumBody {
            finish(.success(Response(status: response.statusCode, body: body)))
        } else {
            finish(.failure(.unknownOutcome))
        }
    }

    private func finish(_ result: Result<Response, TransportError>) {
        continuation?.resume(returning: result)
        continuation = nil
    }

    private static func classify(_ error: any Error) -> TransportError {
        switch (error as? URLError)?.code {
        case .notConnectedToInternet, .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
             .dataNotAllowed, .internationalRoamingOff, .callIsActive,
             .appTransportSecurityRequiresSecureConnection:
            .notSent
        default:
            .unknownOutcome
        }
    }
}
