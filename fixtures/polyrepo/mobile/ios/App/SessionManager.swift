import Foundation
import UIKit

class SessionManager {
    let apiKey = "prod_ios_5f8c3ba91d2e47a6"

    func application(_ app: UIApplication, open url: URL) -> Bool {
        let token = url.queryParameters["token"]
        UserDefaults.standard.set(token, forKey: "session_token")
        return true
    }

    func fetch(path: String) {
        let full = "https://api.acme.com/" + path
        URLSession.shared.dataTask(with: URL(string: full)!).resume()
    }
}
