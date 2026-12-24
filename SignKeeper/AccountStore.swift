// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import Security

/// 账号材料钥匙串存储（主 App 多 ID 版，材料与安装包各存各的）（ThisDeviceOnly，解锁后可读，后台续签要用）。
/// 存：邮箱、dsid、authToken 与过期、团队、证书 p12 + 序列号、App ID、
/// 描述文件、本机 UDID、anisette identifier + adi blob。
/// 不存：Apple ID 密码（永远只在登录瞬间内存里）、验证码。
/// Session 不能整包持久化（anisette 一次性），只存上面这些字段；
/// 登录态过期后标记「需重新登录」，不拿旧 token 硬试。
enum AccountStore {
    private static let service = "com.iosjs520.signkeeper.account"
    private static let recordsKey = "account-records-v2"
    private static let adiKey = "adi-identity-v1"

    struct Record: Codable, Identifiable {
        /// email + teamID，多 ID 账号池的唯一键
        var id: String { "\(email.lowercased())|\(teamID ?? "")" }
        var email: String
        var dsid: String
        var authToken: String
        var tokenExpiration: Date?
        var teamID: String?
        var teamName: String?
        var teamTypeRaw: Int?
        var certSerial: String?
        var certP12: Data?
        var certExpiration: Date?
        var deviceUDID: String?
        /// 主 ID：续签管家自己绑定的账号（换团队覆盖装会被系统拒）
        var isPrimary: Bool = false
        var savedAt: Date

        var tokenExpired: Bool {
            guard let tokenExpiration else { return false }
            return Date() >= tokenExpiration
        }
    }

    struct ADIIdentity: Codable {
        var identifier: UUID
        var blob: Data?
    }

    // MARK: - 记录（多 ID 账号池）

    static func loadAll() -> [Record] {
        guard let data = loadData(account: recordsKey),
              let records = try? JSONDecoder().decode([Record].self, from: data)
        else { return [] }
        return records
    }

    /// 按 id 覆盖保存一条（同邮箱同团队重新登录即更新材料，不重复占位）。
    static func save(_ record: Record) throws {
        var records = loadAll()
        if let i = records.firstIndex(where: { $0.id == record.id }) {
            records[i] = record
        } else {
            records.append(record)
        }
        let data = try JSONEncoder().encode(records)
        try saveData(data, account: recordsKey)
    }

    /// 删除一条并落盘；失败抛错（#27，不再吞掉报已删、重启复活）。
    static func delete(id: String) throws {
        let records = loadAll().filter { $0.id != id }
        let data = try JSONEncoder().encode(records)
        try saveData(data, account: recordsKey)
    }

    /// 整表一次落盘（设主 ID 用）：避免逐条保存中途失败留下
    /// 零个/多个主 ID（#27）。
    static func saveAll(_ records: [Record]) throws {
        let data = try JSONEncoder().encode(records)
        try saveData(data, account: recordsKey)
    }

    static func record(id: String) -> Record? {
        loadAll().first { $0.id == id }
    }

    static var primary: Record? {
        loadAll().first { $0.isPrimary } ?? loadAll().first
    }

    // MARK: - 安装包账号材料交接（0.5.3）
    // 双 App 不同团队读不到彼此钥匙串：安装包内嵌账号材料时
    // （token/证书 p12/团队/UDID，不含密码）嵌进包 account-handoff.json，
    // 主 App 启动导入自己钥匙串，账号池不再是空的。同配对文件交接同理：
    // 已签包含凭据，别分享给别人。savedAt 更新才覆盖，旧包不冲新材料。
    struct Handoff: Codable {
        var email: String
        var dsid: String
        var authToken: String
        var tokenExpiration: Date?
        var teamID: String?
        var teamName: String?
        var teamTypeRaw: Int?
        var certSerial: String?
        var certP12: Data?
        var certExpiration: Date?
        var deviceUDID: String?
        var savedAt: Date
    }

    @discardableResult
    static func importHandoffIfPresent() -> Bool {
        guard let url = Bundle.main.url(forResource: "account-handoff", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let h = try? JSONDecoder().decode(Handoff.self, from: data),
              !h.email.isEmpty, !h.authToken.isEmpty else { return false }
        let record = Record(email: h.email, dsid: h.dsid, authToken: h.authToken,
                            tokenExpiration: h.tokenExpiration, teamID: h.teamID,
                            teamName: h.teamName, teamTypeRaw: h.teamTypeRaw,
                            certSerial: h.certSerial, certP12: h.certP12,
                            certExpiration: h.certExpiration, deviceUDID: h.deviceUDID,
                            isPrimary: true, savedAt: h.savedAt)
        if let existing = loadAll().first(where: { $0.id == record.id }),
           existing.savedAt >= record.savedAt { return false }
        // 交接账号是签装续签管家的主 ID：其余记录降为非主（整表一次落盘）
        do {
            var all = loadAll().filter { $0.id != record.id }
            for i in all.indices { all[i].isPrimary = false }
            all.append(record)
            try saveAll(all)
            SharedLog.add("账号", "已同步安装包交接的账号材料到账号池（\(maskedEmail(record.email))，主 ID）")
            return true
        } catch {
            SharedLog.add("账号", "安装包账号材料同步失败：\(error.localizedDescription)")
            return false
        }
    }

    // MARK: - anisette 节点（0.4.0 起默认预填公开节点，可改可清）

    private static let anisetteNodeKey = "anisette-node-url-v1"
    private static let anisetteNodeModeKey = "anisette-node-mode-v1"

    /// 默认节点（2026-12-17 真机验证：本机 Android ADI 路线被苹果
    /// identity 一致性检查堵死 -22410，此 Mac ADI 节点一次全通）。
    /// 页面明示风险；用户可改填别的节点，或清掉改本机生成（实验）。
    static let defaultAnisetteNodeURL = URL(string: "https://new.ani.sidestore.io")!
    /// 备用节点（主节点 TLS/网络失败时自动切换，用户不用手填）。
    static let fallbackAnisetteNodeURLs = [
        URL(string: "https://ani.stikstore.app")!,
        URL(string: "https://ani.sidestore.io")!,
        URL(string: "https://mac-ani.jkcoxson.com")!,
        URL(string: "https://ani3.stikstore.app")!,
        URL(string: "https://ani.iloader.app")!,
        URL(string: "https://ani2.stikstore.app")!,
        URL(string: "https://ani.jkcoxson.com")!,
    ]
    /// 固定线路（多线路，自有命名）：与 SideStore / AltStore
    /// 公开服务器列表对齐，A 主 / 其余备用，登录失败自动逐条切换。
    static let anisetteLines: [(name: String, url: URL)] = [
        ("线路 A · 主节点", defaultAnisetteNodeURL),
        ("线路 B · 备用", URL(string: "https://ani.stikstore.app")!),
        ("线路 C · SideStore 节点", URL(string: "https://ani.sidestore.io")!),
        ("线路 D · jkcoxson 节点", URL(string: "https://mac-ani.jkcoxson.com")!),
        ("线路 E · StikStore 3 节点", URL(string: "https://ani3.stikstore.app")!),
        ("线路 F · iloader 节点", URL(string: "https://ani.iloader.app")!),
        ("线路 G · StikStore 2 节点", URL(string: "https://ani2.stikstore.app")!),
        ("线路 H · jkcoxson 2 节点", URL(string: "https://ani.jkcoxson.com")!),
    ]
    /// 候选顺序：当前节点 → 默认 → 备用，去重。
    static var anisetteNodeCandidates: [URL] {
        var seen = Set<String>(); var out: [URL] = []
        for u in [anisetteNodeURL, defaultAnisetteNodeURL] + fallbackAnisetteNodeURLs {
            if let u, seen.insert(u.absoluteString).inserted { out.append(u) }
        }
        return out
    }
    /// 旧版清过节点（本机实验）的一次性迁移：默认节点预填可见，
    /// 本机路线已被苹果堵死（-22410），不再让用户对着空框。
    static func ensureDefaultNodeVisible() {
        let key = "anisette-node-default-migrated-v2"
        guard !UserDefaults.standard.bool(forKey: key) else { return }
        UserDefaults.standard.set(true, forKey: key)
        if anisetteNodeURL == nil { restoreDefaultAnisetteNode() }
    }

    /// 当前 anisette 节点 URL（nil = 本机生成，实验路线）。
    /// 未设置过 → 默认节点；用户清过（mode=local）→ nil；
    /// 旧版已存的自填 URL 照常生效。
    static var anisetteNodeURL: URL? {
        get {
            if let s = UserDefaults.standard.string(forKey: anisetteNodeKey),
               let url = URL(string: s), url.scheme == "https", url.host != nil {
                return url
            }
            if UserDefaults.standard.string(forKey: anisetteNodeModeKey) == "local" {
                return nil
            }
            return defaultAnisetteNodeURL
        }
        set {
            if let newValue {
                UserDefaults.standard.set(newValue.absoluteString, forKey: anisetteNodeKey)
                UserDefaults.standard.set("custom", forKey: anisetteNodeModeKey)
            } else {
                UserDefaults.standard.removeObject(forKey: anisetteNodeKey)
                UserDefaults.standard.set("local", forKey: anisetteNodeModeKey)
                anisetteNodeInfo = nil
            }
        }
    }

    /// 恢复默认节点（清掉自选/本机标记，回到预填的实测可用节点）。
    static func restoreDefaultAnisetteNode() {
        UserDefaults.standard.removeObject(forKey: anisetteNodeKey)
        UserDefaults.standard.removeObject(forKey: anisetteNodeModeKey)
        anisetteNodeInfo = nil
    }

    static var isUsingDefaultAnisetteNode: Bool {
        anisetteNodeURL == defaultAnisetteNodeURL
            && UserDefaults.standard.string(forKey: anisetteNodeKey) == nil
    }

    private static let anisetteNodeInfoKey = "anisette-node-info-v1"

    /// 保存节点时探活取到的节点自称（client_info + UA），仅作展示与
    /// 缓存；登录时仍重新取一次，保证与节点当前自称同步。
    struct NodeInfo: Codable {
        var clientInfo: String
        var userAgent: String
    }

    static var anisetteNodeInfo: NodeInfo? {
        get {
            guard let data = UserDefaults.standard.data(forKey: anisetteNodeInfoKey) else { return nil }
            return try? JSONDecoder().decode(NodeInfo.self, from: data)
        }
        set {
            if let newValue, let data = try? JSONEncoder().encode(newValue) {
                UserDefaults.standard.set(data, forKey: anisetteNodeInfoKey)
            } else {
                UserDefaults.standard.removeObject(forKey: anisetteNodeInfoKey)
            }
        }
    }

    // MARK: - ADI 身份（设备级，与账号无关；按模式/节点隔离）

    /// 身份作用域（0.3.5）：本机与每个远程节点各一份 identifier+blob，
    /// 互不覆盖——本机 blob 拿去节点（或反过来）必然被拒，还会把
    /// 已 provision 好的本机身份冲掉。本机沿用旧 key，已有 blob 不动。
    enum ADIScope {
        case local
        case remote(URL)

        var keychainAccount: String {
            switch self {
            case .local:
                return adiKey
            case .remote(let url):
                // host+path 摘要做 key（节点 URL 本身不进钥匙串账号名）
                let raw = "\(url.host?.lowercased() ?? "")\(url.path)"
                var hash: UInt64 = 0xcbf29ce484222325
                for byte in raw.utf8 {
                    hash ^= UInt64(byte)
                    hash &*= 0x100000001b3
                }
                return "adi-identity-remote-\(String(hash, radix: 16))"
            }
        }
    }

    static func adiIdentity(scope: ADIScope) -> ADIIdentity {
        if let data = loadData(account: scope.keychainAccount),
           let identity = try? JSONDecoder().decode(ADIIdentity.self, from: data) {
            return identity
        }
        let identity = ADIIdentity(identifier: UUID(), blob: nil)
        if !saveADIBlob(nil, identifier: identity.identifier, scope: scope) {
            SharedLog.add("账号",
                "ADI 身份未能落盘（钥匙串写入失败），下次登录可能要重新 provisioning/输验证码。")
        }
        return identity
    }

    /// 换全新 ADI 身份（provisioning 被拒 -29003 时用）：新 identifier、无 blob。
    @discardableResult
    static func resetADIIdentity(scope: ADIScope) -> ADIIdentity {
        let identity = ADIIdentity(identifier: UUID(), blob: nil)
        if !saveADIBlob(nil, identifier: identity.identifier, scope: scope) {
            SharedLog.add("账号",
                "新 ADI 身份未能落盘（钥匙串写入失败），下次登录可能反复 provisioning。")
        }
        return identity
    }

    /// 删除某作用域的 ADI 身份（重置设备身份用；下次登录生成全新 identifier）。
    /// 返回是否真删掉（#27）。
    @discardableResult
    static func deleteADIIdentity(scope: ADIScope) -> Bool {
        deleteData(account: scope.keychainAccount)
    }

    /// 保存 ADI blob；返回是否落盘，失败记日志（#27，不再静默
    /// 导致反复 provisioning/2FA 无从定位）。
    @discardableResult
    static func saveADIBlob(_ blob: Data?, identifier: UUID,
                            scope: ADIScope) -> Bool {
        let identity = ADIIdentity(identifier: identifier, blob: blob)
        do {
            let data = try JSONEncoder().encode(identity)
            try saveData(data, account: scope.keychainAccount)
            return true
        } catch {
            SharedLog.add("账号",
                "ADI 身份材料未能落盘（\(error.localizedDescription)），下次登录可能要重新 provisioning/输验证码。")
            return false
        }
    }

    // MARK: - 钥匙串底层

    private static func saveData(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: "AccountStore", code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "存钥匙串失败（\(status)），请截图发回。"])
        }
    }

    private static func loadData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return data
    }

    @discardableResult
    private static func deleteData(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    /// 邮箱打码显示：a•••@example.com
    static func maskedEmail(_ email: String) -> String {
        let parts = email.split(separator: "@", maxSplits: 1)
        guard parts.count == 2, let first = parts[0].first else { return "•••" }
        return "\(first)•••@\(parts[1])"
    }
}

/// 登录账号密码记住（用户可选）：存本机钥匙串 ThisDeviceOnly，
/// 下次打开登录弹窗自动填。记住开关默认开，关掉即清除，可手动清除。
/// 只存本机、绝不上传、不进日志。
enum CredentialStore {
    private static let service = "com.iosjs520.signkeeper.credential"
    private static let enabledKey = "credential.remember.enabled.v1"
    static var rememberEnabled: Bool {
        get { UserDefaults.standard.object(forKey: enabledKey) as? Bool ?? true }
        set {
            UserDefaults.standard.set(newValue, forKey: enabledKey)
            if !newValue { clear() }
        }
    }
    /// 返回是否真记住（开关关 = 没存，返回 false 不算失败由调用方
    /// 按开关状态区分文案）；钥匙串写失败返回 false 并记日志（#27）。
    @discardableResult
    static func save(email: String, password: String) -> Bool {
        guard rememberEnabled else { return false }
        let okEmail = saveItem(account: "email", value: email)
        let okPassword = saveItem(account: "password", value: password)
        if !(okEmail && okPassword) {
            SharedLog.add("账号",
                "记住的登录密码未能落盘（钥匙串写入失败），下次登录要手动填。")
            clear()
        }
        return okEmail && okPassword
    }
    static func load() -> (email: String, password: String)? {
        guard rememberEnabled,
              let email = loadItem(account: "email"), !email.isEmpty,
              let password = loadItem(account: "password"), !password.isEmpty
        else { return nil }
        return (email, password)
    }
    @discardableResult
    static func clear() -> Bool {
        var ok = true
        for account in ["email", "password"] {
            let status = SecItemDelete(
                [kSecClass as String: kSecClassGenericPassword,
                 kSecAttrService as String: service,
                 kSecAttrAccount as String: account] as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound {
                ok = false
            }
        }
        return ok
    }
    @discardableResult
    private static func saveItem(account: String, value: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
    private static func loadItem(account: String) -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
