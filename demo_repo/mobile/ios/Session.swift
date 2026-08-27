import Foundation
class Session {
    func save(token: String) {
        UserDefaults.standard.set(token, forKey: "auth_token")
    }
    func fetch(url: String) {
        URLSession.shared.dataTask(with: URL(string: url)!) { d, r, e in }.resume()
    }
}
