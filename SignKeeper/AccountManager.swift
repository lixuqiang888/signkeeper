// SPDX-License-Identifier: AGPL-3.0-only
import Combine
import Foundation
import SideSign
import UIKit

/// 主 App 账号池流程（0.2.0 真引擎）：
/// ADI 库准备 → Apple ID 登录（含双重认证/账号修复）→ 团队 →
/// 证书对账/申请 → 注册本机设备 → 存钥匙串（多 ID）。
/// 描述文件不在添加 ID 时申请，签每个 App 时按 Bundle ID 现申请
/// （用存下的 dsid/token + 新鲜 anisette 重建会话，token 过期需重新登录）。
/// 材料存本机钥匙串；安装包内嵌交接时
/// 交接账号材料（account-handoff.json），主 App 启动自动同步进账号池。
/// 密码只在登录瞬间内存里用，不落盘、不进日志；验证码/token/私钥同样不进日志。
@MainActor
final class AccountManager: ObservableObject {
    static let shared = AccountManager()

    static let mainBundleID = "com.iosjs520.signkeeper"
    static let xcodeVersion = "27.0 (27A5218g)"

    struct StepItem: Identifiable {
        enum State { case pending, running, done, warning, failed }
        var id: String { title }
        var title: String
        var state: State = .pending
        var detail: String = ""
    }

    @Published private(set) var steps: [StepItem] = AccountManager.freshSteps()
    @Published private(set) var isBusy = false
    @Published private(set) var statusText = ""
    @Published private(set) var errorText: String?
    @Published private(set) var teams: [Team] = []
    @Published private(set) var selectedTeam: Team?
    @Published private(set) var twoFactorRequest: TwoFactorRequest?
    @Published private(set) var repairPrompt: (url: URL, message: String)?
    @Published private(set) var certCandidates: [X509Certificate] = []
    @Published private(set) var awaitingCertDecision = false
    @Published private(set) var needsPairing = false
    @Published private(set) var finishedSummary: [String] = []
    @Published private(set) var savedRecords: [AccountStore.Record] = []

    private var authSession: AuthSession?
    private var portalCerts: [X509Certificate] = []
    private var device: (udid: String, name: String)?
    private var autoResumeTask: Task<Void, Never>?
    /// 503 自动换线路重试计数（登录整段重试，最多换 3 条线）
    private var login503Retry = 0
    private var lastLoginNodeURL: URL?
    private var twoFactorContinuation: CheckedContinuation<TwoFactorResponse, Never>?
    private var repairContinuation: CheckedContinuation<AccountRepairDecision, Never>?
    /// 静默重登单飞（#26）：同账号并发只跑一轮，其余等同一结果。
    private var silentReloginTasks: [String: Task<AccountStore.Record, Error>] = [:]
    /// 账号代次：删除/设主 ID 时递增，静默重登保存前核对，
    /// 防已删账号被重登完成复活、旧记录覆盖新状态（#26）。
    private var accountGenerations: [String: Int] = [:]
    /// 本次登录记住密码是否真落盘（步骤文案按开关+结果显示，#56/#27）
    private var credentialRemembered = false

    private init() {
        SideSignLogging.setLogging(false) // 上游日志默认全关（verbose 会打 token）
        _ = AccountStore.importHandoffIfPresent()
        savedRecords = AccountStore.loadAll()
    }

    private static func freshSteps() -> [StepItem] {
        ["准备 ADI 库", "登录 Apple ID", "选择团队", "证书对账", "注册本机设备", "保存到钥匙串"]
            .map { StepItem(title: $0) }
    }

    private func setStep(_ title: String, _ state: StepItem.State, detail: String = "") {
        if let i = steps.firstIndex(where: { $0.title == title }) {
            steps[i].state = state
            if !detail.isEmpty { steps[i].detail = detail }
        }
    }

    var isLoggedIn: Bool { authSession != nil }

    /// 页面出现时刷新：安装包交接同步的材料立刻进账号池，不用杀 App。
    func reloadSavedRecords() {
        _ = AccountStore.importHandoffIfPresent()
        savedRecords = AccountStore.loadAll()
    }

    // MARK: - 登录

/// 多节点容错：依次试候选节点取自称，TLS/网络失败自动切下一个；
    /// 成功节点记回设置（UI 可见）。全失败抛最后一个错并说明代理问题。
    static func resolveAnisetteNode() async throws
        -> (url: URL, info: AnisetteDataManager.RemoteServerInfo) {
        AccountStore.ensureDefaultNodeVisible()
        var lastError: Error?
        for candidate in AccountStore.anisetteNodeCandidates {
            do {
                let info = try await AnisetteDataManager.fetchRemoteServerInfo(url: candidate)
                if candidate == AccountStore.defaultAnisetteNodeURL {
                    AccountStore.restoreDefaultAnisetteNode()
                } else {
                    AccountStore.anisetteNodeURL = candidate
                }
                AccountStore.anisetteNodeInfo = .init(clientInfo: info.clientInfo,
                                                      userAgent: info.userAgent)
                SharedLog.add("账号", "anisette 节点已连通：\(candidate.host ?? "?")")
                return (candidate, info)
            } catch {
                lastError = error
                SharedLog.add("账号", "节点 \(candidate.host ?? "?") 失败（\(error.localizedDescription)），自动切换下一个")
            }
        }
        throw lastError ?? AnisetteError.invalidURL
    }

    func login(email: String, password: String) async {
        guard !isBusy else { return }
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard email.contains("@"), !password.isEmpty else {
            errorText = "先填 Apple ID 邮箱和密码。"
            return
        }
        isBusy = true
        errorText = nil
        finishedSummary = []
        teams = []
        selectedTeam = nil
        certCandidates = []
        awaitingCertDecision = false
        needsPairing = false
        steps = Self.freshSteps()
        defer { isBusy = false }

        do {
            // anisette 来源：默认本机生成；用户在账号页填了节点才走远程
            // （PLAN 预留的用户自选兜底，页面明示风险）。
            AccountStore.ensureDefaultNodeVisible()
            var nodeURL = AccountStore.anisetteNodeURL
            var remoteInfo: AnisetteDataManager.RemoteServerInfo?
            if nodeURL != nil {
                statusText = "正在连接验证节点（失败自动切换备用）…"
                let resolved = try await Self.resolveAnisetteNode()
                nodeURL = resolved.url; remoteInfo = resolved.info
                lastLoginNodeURL = nodeURL
            }
            if let nodeURL {
                setStep("准备 ADI 库", .done, detail: "使用节点 \(nodeURL.host ?? "")")
                SharedLog.add("账号", "anisette 使用节点 \(nodeURL.host ?? "?")（非本机生成）")
            } else {
                setStep("准备 ADI 库", .running)
                statusText = "正在准备本机 anisette（ADI 库只从苹果官方 CDN 运行时抽取）…"
                try await ADILibraryDownloader.ensureLibraries { [weak self] text in
                    Task { @MainActor in self?.statusText = text }
                }
                setStep("准备 ADI 库", .done, detail: "已就位")
            }

            setStep("登录 Apple ID", .running)
            statusText = "正在向苹果登录（密码只在本机内存中使用）…"
            // 身份按模式/节点隔离（0.3.5）：本机与节点各一份，不互冲。
            let scope: AccountStore.ADIScope = nodeURL.map { .remote($0) } ?? .local
            var identity = AccountStore.adiIdentity(scope: scope)
            let manager = AnisetteDataManager(mode: nodeURL.map { .remote(server: $0) } ?? .localODA(
                libsDir: ADILibraryDownloader.libsDirectory,
                provisioningDir: ADILibraryDownloader.provisioningDirectory
            ))
            // 远程模式先取节点自称（/v3/client_info），全程同步；
            // 取不到显式失败，绝不拿本机安卓自称顶替 Mac 节点。
            let anisette: AnisetteData
            do {
                let (data, newBlob) = try await manager.fetchAnisetteData(
                    identifier: identity.identifier,
                    existingAdiBlob: identity.blob,
                    remoteServerInfo: remoteInfo
                )
                if let newBlob {
                    AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
                }
                anisette = data
            } catch {
                let text = "\(error.localizedDescription)"
                if nodeURL != nil, text.contains("-45061"), identity.blob != nil {
                    // 节点 blob 失效（-45061）：只清该节点 blob，
                    // 自动重新 provisioning 一次（identifier 不变）。
                    SharedLog.add("账号", "节点 blob 被拒（-45061），清该节点 blob 重新 provisioning 一次")
                    statusText = "节点保存的设备材料已失效，正在重新准备…"
                    AccountStore.saveADIBlob(nil, identifier: identity.identifier, scope: scope)
                    let (data, newBlob) = try await manager.fetchAnisetteData(
                        identifier: identity.identifier,
                        existingAdiBlob: nil,
                        remoteServerInfo: remoteInfo
                    )
                    if let newBlob {
                        AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
                    }
                    anisette = data
                } else {
                    // 本机 provisioning 被苹果拒（401 / ec -29003）：旧身份
                    // 可能已被标记，换全新身份自动重试一次。
                    guard nodeURL == nil, text.contains("401") || text.contains("-29003") else { throw error }
                    SharedLog.add("账号", "anisette provisioning 被拒（\(text)），换全新 ADI 身份重试一次")
                    statusText = "苹果拒绝了旧设备身份，正在换新身份重试…"
                    try? FileManager.default.removeItem(at: ADILibraryDownloader.provisioningDirectory)
                    try? FileManager.default.createDirectory(at: ADILibraryDownloader.provisioningDirectory, withIntermediateDirectories: true)
                    identity = AccountStore.resetADIIdentity(scope: scope)
                    let (data, newBlob) = try await manager.fetchAnisetteData(
                        identifier: identity.identifier,
                        existingAdiBlob: nil
                    )
                    if let newBlob {
                        AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
                    }
                    anisette = data
                }
            }
            SharedLog.add("账号", "anisette 已就绪（\(nodeURL == nil ? "本机生成" : "自选节点")），开始登录 \(AccountStore.maskedEmail(email))")

            // SignKeeper 0.3.6：输码后刷新 anisette（同 identity 换新
            // OTP/clientTime）+ 阶段日志进 SharedLog，定位 -22410。
            let refresher: @Sendable () async throws -> AnisetteData = {
                let (data, newBlob) = try await manager.fetchAnisetteData(
                    identifier: identity.identifier,
                    existingAdiBlob: AccountStore.adiIdentity(scope: scope).blob,
                    remoteServerInfo: remoteInfo,
                    forceRefresh: true
                )
                if let newBlob {
                    AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
                }
                return data
            }
            let auth = try await DeveloperPortal.shared.authenticate(
                appleID: email,
                password: password,
                anisetteData: anisette,
                xcodeVersion: Self.xcodeVersion,
                machinePassword: nil,
                accountRepairHandler: { [weak self] url, message in
                    await self?.askRepair(url: url, message: message) ?? .cancel
                },
                verificationHandler: { [weak self] request in
                    await self?.askTwoFactor(request) ?? .cancel
                },
                anisetteRefresher: refresher,
                stageHandler: { text in
                    SharedLog.add("账号", "阶段：\(text)")
                }
            )
            authSession = auth
            login503Retry = 0
            credentialRemembered = CredentialStore.save(
                email: email, password: password)
            setStep("登录 Apple ID", .done, detail: AccountStore.maskedEmail(auth.account.appleID))
            SharedLog.add("账号", "登录成功 \(AccountStore.maskedEmail(auth.account.appleID))")

            setStep("选择团队", .running)
            statusText = "正在读取团队…"
            let fetched = try await DeveloperPortal.shared.fetchTeams(for: auth.account, session: auth.session)
            teams = fetched
            if fetched.count == 1, let only = fetched.first {
                setStep("选择团队", .done, detail: teamLabel(only))
                await prepare(team: only)
            } else {
                setStep("选择团队", .running, detail: "共 \(fetched.count) 个团队，选一个继续")
                statusText = "这个账号有 \(fetched.count) 个团队，选一个继续。"
            }
        } catch {
            // 苹果登录端 503/non-plist（边缘繁忙或当前线路自称被边缘拒）
            // 或 -29004 environment mismatch（当前线路身份被苹果拒绝）：
            // 自动换下一条验证线路整段重试登录，用户不用手换不用重填。
            // 最多换 3 条；验证码若已输过可能要再输一次（新会话）。
            if Self.isRetryableLineError(error), let current = lastLoginNodeURL,
               login503Retry < 3,
               let next = Self.nextLine(after: current) {
                login503Retry += 1
                AccountStore.anisetteNodeURL = next
                let name = AccountStore.anisetteLines.first { $0.url == next }?.name ?? next.host ?? "下一条"
                SharedLog.add("账号", "当前线路被苹果拒绝，自动换线路重试（第 \(login503Retry) 次 → \(name)）")
                statusText = "当前线路被苹果拒绝，已自动换到\(name)重试，不用重新填…"
                errorText = nil
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                isBusy = false
                await login(email: email, password: password)
                return
            }
            login503Retry = 0
            let message = Self.chineseError(error)
            errorText = message
            statusText = ""
            for step in steps where step.state == .running {
                setStep(step.title, .failed)
            }
            SharedLog.add("账号", "流程失败：\(message)")
        }
    }

    func chooseTeam(_ team: Team) async {
        guard !isBusy, authSession != nil else { return }
        isBusy = true
        errorText = nil
        defer { isBusy = false }
        setStep("选择团队", .done, detail: teamLabel(team))
        await prepare(team: team)
    }

    /// 配对完成后点「继续准备」走这里（登录态还在内存里）。
    func resumePrepare() async {
        guard let team = selectedTeam else { return }
        await chooseTeam(team)
    }

    /// 通道/配对就绪后自动继续，不用手动点「继续准备」：
    /// 每 10 秒查一次（最多约 10 分钟），就绪立刻 resume。
    private func scheduleAutoResume() {
        autoResumeTask?.cancel()
        autoResumeTask = Task { @MainActor [weak self] in
            for _ in 0..<60 {
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                guard let self, !Task.isCancelled else { return }
                // busy 只等下一轮，不永久退出（#28）；明确终态才停。
                guard self.needsPairing, self.authSession != nil else { return }
                if self.isBusy { continue }
                if PairingManager.shared.storedDevice() != nil {
                    SharedLog.add("账号", "配对文件已就绪，自动继续准备")
                    await self.resumePrepare()
                    return
                }
            }
        }
    }

    func teamLabel(_ team: Team) -> String {
        "\(team.name)（\(team.isPaid ? "付费" : "免费")团队）"
    }

    // MARK: - 准备材料（证书→设备→App ID→描述文件→保存）

    private func prepare(team: Team) async {
        guard let auth = authSession else { return }
        selectedTeam = team
        needsPairing = false
        do {
            // 先确认配对通道能读 UDID（注册设备要用）；没配对就停在这里提示，
            // 登录态保留在内存，配对完点「继续准备」即可，不用重新登录。
            setStep("注册本机设备", .running, detail: "读取本机 UDID…")
            statusText = "正在读取本机 UDID…"
            if let stored = PairingManager.shared.storedDevice() {
                // 配对文件自带 UDID：注册设备不依赖活通道，蜂窝下也能走完
                device = stored
                autoResumeTask?.cancel(); autoResumeTask = nil
                SharedLog.add("账号", "UDID 取自配对文件（后四位 \(String(stored.udid.suffix(4)))），不依赖活通道")
            } else {
            do {
                device = try await PairingManager.shared.currentDevice()
                autoResumeTask?.cancel(); autoResumeTask = nil
            } catch {
                let paired = PairingManager.shared.isPaired
                needsPairing = true
                setStep("注册本机设备", .warning, detail: paired ? "已配对，通道暂不应答，自动重试中" : "还没配对")
                statusText = paired
                    ? "登录已成功，已配对，只是回环通道暂时不应答。正在自动重试，不用手动点。"
                    : "登录已成功，还差配对。完成配对后会自动继续，不用重新登录。"
                SharedLog.add("账号", "等待通道后自动继续准备（已配对=\(paired)）：\(error.localizedDescription)")
                scheduleAutoResume()
                return
            }
            }
            setStep("注册本机设备", .pending, detail: "UDID 后四位 \(String(device!.udid.suffix(4)))")

            // 证书对账
            setStep("证书对账", .running)
            statusText = "正在和开发者门户对账证书…"
            portalCerts = try await DeveloperPortal.shared.fetchCertificates(for: team, session: auth.session)
            if let reused = reusableLocalKeyStore(team: team) {
                setStep("证书对账", .done, detail: "复用本地已有证书（序列号后四位 \(String(reused.certificate.serialNumberHex.suffix(4)))）")
                SharedLog.add("账号", "证书对账：本地与门户一致，复用已有证书")
                try await finishPrepare(team: team, keyStore: reused)
            } else if portalCerts.isEmpty {
                statusText = "门户还没有证书，正在申请新证书…"
                let keyStore = try await createCertificate(team: team)
                try await finishPrepare(team: team, keyStore: keyStore)
            } else {
                certCandidates = portalCerts
                awaitingCertDecision = true
                setStep("证书对账", .warning, detail: "门户有 \(portalCerts.count) 张证书，但本地没有对应私钥")
                statusText = "门户已有证书、本地没有私钥（可能在别的工具里建的）。请选择：保留旧证书再新建一张，或吊销一张后重建。"
                SharedLog.add("账号", "证书对账：门户有 \(portalCerts.count) 张、本地无私钥，等待用户选择")
            }
        } catch {
            fail(error)
        }
    }

    enum CertDecision {
        case createKeepingExisting
        case revokeAndCreate(X509Certificate)
        case cancel
    }

    func resolveCertDecision(_ decision: CertDecision) async {
        guard !isBusy, let auth = authSession, let team = selectedTeam else { return }
        isBusy = true
        errorText = nil
        defer { isBusy = false }
        awaitingCertDecision = false
        do {
            switch decision {
            case .cancel:
                setStep("证书对账", .warning, detail: "已取消")
                statusText = "已取消证书处理。材料还没备齐，之后可重新走准备流程。"
                return
            case .createKeepingExisting:
                statusText = "保留旧证书，正在新建一张…"
                let keyStore = try await createCertificate(team: team)
                try await finishPrepare(team: team, keyStore: keyStore)
            case .revokeAndCreate(let cert):
                statusText = "正在吊销所选证书…"
                _ = try await DeveloperPortal.shared.revokeCertificate(cert, for: team, session: auth.session)
                SharedLog.add("账号", "已吊销证书（序列号后四位 \(String(cert.serialNumberHex.suffix(4)))）")
                statusText = "已吊销，正在新建证书…"
                let keyStore = try await createCertificate(team: team)
                try await finishPrepare(team: team, keyStore: keyStore)
            }
        } catch {
            fail(error)
        }
    }

    private func reusableLocalKeyStore(team: Team) -> KeyStore? {
        guard let record = AccountStore.loadAll().first(where: {
                  $0.teamID == team.identifier
                      && $0.email.caseInsensitiveCompare(authSession?.account.appleID ?? "") == .orderedSame
              }),
              let serial = record.certSerial,
              let p12 = record.certP12,
              portalCerts.contains(where: { $0.serialNumberHex.caseInsensitiveCompare(serial) == .orderedSame })
        else { return nil }
        return try? KeyStore(p12Data: p12)
    }

    private func createCertificate(team: Team) async throws -> KeyStore {
        guard let auth = authSession else { throw DeveloperPortalError.unknown(cause: "未登录") }
        let deviceName = device?.name ?? UIDevice.current.name
        let machineName = "续签管家 - \(deviceName)"
        let keyStore = try await DeveloperPortal.shared.addCertificate(
            machineName: machineName, type: .development, to: team, session: auth.session)
        setStep("证书对账", .done, detail: "已新建（\(machineName)）")
        SharedLog.add("账号", "证书已新建，序列号后四位 \(String(keyStore.certificate.serialNumberHex.suffix(4)))")
        return keyStore
    }

    private func finishPrepare(team: Team, keyStore: KeyStore) async throws {
        guard let auth = authSession, let device else {
            throw DeveloperPortalError.unknown(cause: "登录态或设备信息缺失，请重新登录")
        }

        // 注册本机设备（已注册视为成功）
        setStep("注册本机设备", .running)
        statusText = "正在把本机注册到团队…"
        do {
            _ = try await DeveloperPortal.shared.registerDevice(
                name: device.name, identifier: device.udid, type: .iPhone, team: team, session: auth.session)
            setStep("注册本机设备", .done, detail: "已注册（UDID 后四位 \(String(device.udid.suffix(4)))）")
            SharedLog.add("账号", "本机设备已注册到团队")
        } catch DeveloperPortalError.deviceAlreadyRegistered {
            setStep("注册本机设备", .done, detail: "此前已注册")
            SharedLog.add("账号", "本机设备此前已注册，跳过")
        }

        // 保存钥匙串（多 ID：同邮箱同团队覆盖更新）
        setStep("保存到钥匙串", .running)
        let p12 = try keyStore.exportP12()
        let existing = AccountStore.loadAll()
        var record = AccountStore.Record(
            email: auth.account.appleID,
            dsid: auth.session.dsid,
            authToken: auth.session.authToken,
            tokenExpiration: auth.session.expirationDate,
            teamID: team.identifier,
            teamName: team.name,
            teamTypeRaw: team.type.rawValue,
            certSerial: keyStore.certificate.serialNumberHex,
            certP12: p12,
            certExpiration: keyStore.certificate.notAfter,
            deviceUDID: device.udid,
            savedAt: Date()
        )
        // 第一个添加的 ID 默认主 ID；已有主 ID 不抢
        if existing.isEmpty || existing.first(where: { $0.id == record.id })?.isPrimary == true {
            record.isPrimary = true
        }
        try AccountStore.save(record)
        savedRecords = AccountStore.loadAll()
        let passwordNote = !CredentialStore.rememberEnabled
            ? "记住开关关，密码未保存"
            : credentialRemembered
                ? "密码已记住（本机钥匙串）"
                : "密码未能记住（钥匙串写入失败）"
        setStep("保存到钥匙串", .done, detail: passwordNote)
        SharedLog.add("账号", "材料已存钥匙串（\(passwordNote)），账号池共 \(savedRecords.count) 个 ID")

        finishedSummary = [
            "账号：\(AccountStore.maskedEmail(auth.account.appleID))",
            "团队：\(teamLabel(team))",
            "证书序列号后四位：\(String(keyStore.certificate.serialNumberHex.suffix(4)))" +
                (keyStore.certificate.notAfter.map { "，到期 \($0.formatted(date: .abbreviated, time: .omitted))" } ?? ""),
            "本机设备：已注册（UDID 后四位 \(String(device.udid.suffix(4)))）",
        ]
        statusText = "这个 ID 已加入账号池。去「导入」页选 IPA 就能签名安装；续签自己在首页。"
    }

    private func fail(_ error: Error) {
        let message = Self.chineseError(error)
        errorText = message
        statusText = ""
        for step in steps where step.state == .running {
            setStep(step.title, .failed)
        }
        SharedLog.add("账号", "流程失败：\(message)")
    }

    /// 重置设备身份（0.4.0）：清钥匙串 ADI 身份（本机 + 默认节点 +
    /// 当前节点）、两处 provisioning 目录、lookup bag 静态缓存；
    /// 不清 adi-libs（与身份无关）、不清账号材料/配对。
    /// 新 device-id = 新设备，下次登录重新 provisioning + 大概率重新 2FA。
    /// 只解 identity 与自称不匹配，不解账号限流。
    func resetDeviceIdentity() {
        var failures: [String] = []
        if !AccountStore.deleteADIIdentity(scope: .local) {
            failures.append("本机 ADI 身份没删掉")
        }
        if !AccountStore.deleteADIIdentity(
            scope: .remote(AccountStore.defaultAnisetteNodeURL)) {
            failures.append("默认节点 ADI 身份没删掉")
        }
        if let node = AccountStore.anisetteNodeURL,
           !AccountStore.deleteADIIdentity(scope: .remote(node)) {
            failures.append("当前节点 ADI 身份没删掉")
        }
        let fm = FileManager.default
        for dir in [ADILibraryDownloader.provisioningDirectory,
                    fm.urls(for: .applicationSupportDirectory,
                            in: .userDomainMask)[0]
                        .appendingPathComponent(".sidesign/provisioning",
                                                isDirectory: true)]
        where fm.fileExists(atPath: dir.path) {
            do { try fm.removeItem(at: dir) } catch {
                failures.append("provisioning 目录没清干净")
            }
        }
        DeveloperPortal.clearGrandSlamBagCache()
        if failures.isEmpty {
            SharedLog.add("账号", "已重置设备身份（ADI 身份/provisioning/bag 缓存已清，adi-libs 与账号材料未动）")
            statusText = "设备身份已重置。下次登录会生成新设备身份、重新准备材料并大概率重新输验证码。"
        } else {
            SharedLog.add("账号", "重置设备身份部分失败：\(failures.joined(separator: "；"))")
            statusText = "设备身份重置部分失败：\(failures.joined(separator: "；"))。重启 App 后再重置一次；仍失败截图日志页发回。"
            errorText = statusText
        }
    }

    /// 忙碌/签装中禁删（#26）；落盘失败如实报错不报已删（#27）。
    /// 返回错误文案，nil = 成功。
    @discardableResult
    func deleteRecord(id: String) -> String? {
        if isBusy || SignInstallManager.shared.isBusy {
            let text = "正在处理账号/签装，等当前任务完成再移除这个 ID。"
            errorText = text
            return text
        }
        accountGenerations[id, default: 0] += 1
        do {
            try AccountStore.delete(id: id)
        } catch {
            savedRecords = AccountStore.loadAll()
            let text = "移除失败：账号材料未能落盘（\(error.localizedDescription)），这个 ID 还在账号池里。重启 App 后重试。"
            errorText = text
            SharedLog.add("账号", text)
            return text
        }
        savedRecords = AccountStore.loadAll()
        finishedSummary = []
        SharedLog.add("账号", "已从账号池移除一个 ID（门户上的证书/App ID 未动；用它签的 App 到期后无法续签）")
        return nil
    }

    /// 忙碌/签装中禁切主 ID（#26）；整表一次落盘，失败回滚
    /// 内存状态并报错（#27）。返回错误文案，nil = 成功。
    @discardableResult
    func setPrimary(id: String) -> String? {
        if isBusy || SignInstallManager.shared.isBusy {
            let text = "正在处理账号/签装，等当前任务完成再切换主 ID。"
            errorText = text
            return text
        }
        var records = AccountStore.loadAll()
        guard records.contains(where: { $0.id == id }) else {
            let text = "这个 ID 已不在账号池里，主 ID 未切换。"
            errorText = text
            return text
        }
        for i in records.indices {
            records[i].isPrimary = (records[i].id == id)
            accountGenerations[records[i].id, default: 0] += 1
        }
        do {
            try AccountStore.saveAll(records)
        } catch {
            savedRecords = AccountStore.loadAll()
            let text = "切换主 ID 失败：未能落盘（\(error.localizedDescription)），主 ID 保持原样。重启 App 后重试。"
            errorText = text
            SharedLog.add("账号", text)
            return text
        }
        savedRecords = AccountStore.loadAll()
        finishedSummary = []
        SharedLog.add("账号", "主 ID 已切换（注意：续签管家自己只能用当初签它的团队续签，换主 ID 前想清楚）")
        return nil
    }

    func refreshSaved() {
        _ = AccountStore.importHandoffIfPresent()
        savedRecords = AccountStore.loadAll()
    }

    // MARK: - 双重认证 / 账号修复（状态机回调桥接到 UI）

    private func askTwoFactor(_ request: TwoFactorRequest) async -> TwoFactorResponse {
        twoFactorRequest = request
        statusText = "苹果要求双重认证，按页面提示操作。"
        SharedLog.add("账号", "进入双重认证（\(request.mode.map { "\($0)" } ?? "选择方式")）")
        let response = await withCheckedContinuation { continuation in
            twoFactorContinuation = continuation
        }
        twoFactorRequest = nil
        return response
    }

    func respondTwoFactor(_ response: TwoFactorResponse) {
        twoFactorContinuation?.resume(returning: response)
        twoFactorContinuation = nil
    }

    private func askRepair(url: URL, message: String) async -> AccountRepairDecision {
        repairPrompt = (url: url, message: message)
        SharedLog.add("账号", "苹果要求账号修复，等待用户处理")
        let decision = await withCheckedContinuation { continuation in
            repairContinuation = continuation
        }
        repairPrompt = nil
        return decision
    }

    func respondRepair(_ decision: AccountRepairDecision) {
        repairContinuation?.resume(returning: decision)
        repairContinuation = nil
    }

    /// 苹果登录端 5xx / non-plist = 服务器繁忙或边缘拒绝；
    /// -29004 environment mismatch = 当前线路的 anisette 身份
    /// 被苹果拒绝。两者换一条验证线路都可能恢复，可换线重试。
    static func isRetryableLineError(_ error: Error) -> Bool {
        let text = "\(error.localizedDescription) \(String(describing: error))"
        return text.contains("HTTP 503") || text.contains("HTTP 502")
            || text.contains("HTTP 504") || text.contains("non-plist")
            || text.contains("badServerResponse")
            || text.contains("-29004")
            || text.contains("environment mismatch")
    }

    /// 线路池里当前线的下一条（按 A→H 顺序，不回绕已试过的）。
    static func nextLine(after current: URL) -> URL? {
        let lines = AccountStore.anisetteLines.map(\.url)
        guard let i = lines.firstIndex(of: current) else {
            return lines.first { $0 != current }
        }
        return i + 1 < lines.count ? lines[i + 1] : nil
    }

    // MARK: - 中文错误翻译

    static func chineseError(_ error: Error) -> String {
        if let e = error as? DeveloperPortalError {
            switch e {
            case .incorrectCredentials:
                return "Apple ID 或密码不正确。检查后重试；别连续猛试，会触发苹果风控。"
            case .appSpecificPasswordRequired:
                return "苹果要求使用 App 专用密码。请到 appleid.apple.com 生成专用密码后，用它代替登录密码再试。"
            case .incorrectVerificationCode:
                return "验证码不正确。确认是最新一条验证码，再试一次。"
            case .requiresTwoFactorAuthentication:
                return "这个账号需要双重认证，但认证没完成。请重新登录并完成验证码步骤。"
            case .tooManyAttempts(let cause):
                return "尝试次数过多，苹果暂时限制了登录。等一会儿再试，或到 appleid.apple.com 检查账号状态。原文：\(cause)"
            case .accountRepairRequired(_, let message):
                return "苹果要求先修复账号：\(message) 请到 appleid.apple.com 按提示处理完再回来登录。"
            case .userCancelled:
                return "已取消。"
            case .authenticationHandshakeFailed(let cause):
                return "登录握手失败（可能是 anisette 或网络问题）。检查网络后重试。原文：\(cause)"
            case .invalidAnisetteData(let cause):
                return "本机 anisette 数据无效。重试一次；一直如此请截图日志页发回。原文：\(cause)"
            case .tooManyCertificates:
                return "这个团队的开发证书数量已达上限。免费号通常只能有一张：回上一步选「吊销一张后重建」（注意吊销会影响用那张证书签的 App），或换一个账号。"
            case .maximumAppIDLimitReached:
                return "App ID 数量已达上限（免费号 7 天内最多注册 10 个）。等旧的过期释放，或换一个账号。"
            case .bundleIdentifierUnavailable:
                return "这个 Bundle ID 已被别的团队注册占用，建不了 App ID。签第三方 IPA 时本工具会自动改 Bundle ID 重试；仍失败请截图发回。"
            case .noTeams:
                return "这个账号没有任何开发团队。换一个账号试试。"
            default:
                return "开发者门户操作失败：\(e.errorDescription ?? "\(e)")。请截图本页 + 日志页发回。"
            }
        }
        if let e = error as? ServerError {
            switch e {
            case .underlyingError(let code, let message):
                let lower = message.lowercased()
                if code == 9401 || lower.contains("is not available") {
                    return "这个 Bundle ID 已被别的团队注册占用（苹果错误 9401），本团队建不了同名 App ID。签第三方 IPA 时本工具会自动给 Bundle ID 加后缀重试；仍失败请截图发回。苹果原文：\(message)"
                }
                if lower.contains("maximum app id") || lower.contains("app id limit")
                    || lower.contains("up to 10 app ids") {
                    return "App ID 数量已达上限（免费号 7 天内最多注册 10 个，扩展也各占 1 个）。等旧的过期释放，或换一个账号签。苹果原文（\(code)）：\(message)"
                }
                if lower.contains("maximum number of certificates") || lower.contains("certificate limit") {
                    return "这个团队的开发证书数量已达上限。免费号通常只能有一张：回账号池重新登录该 ID 并选「吊销一张后重建」（吊销会影响用那张证书签的 App），或换一个账号。苹果原文（\(code)）：\(message)"
                }
                if lower.contains("maximum number of devices") || lower.contains("device limit") {
                    return "这个团队注册的设备数已达上限，无法再注册本机。换一个账号，或到开发者门户移除不用的设备。苹果原文（\(code)）：\(message)"
                }
                if lower.contains("already exists") || lower.contains("already registered") {
                    return "门户上已有同名记录（\(code)）。重新登录这个 ID 刷新材料再试；仍失败截图发回。苹果原文：\(message)"
                }
                if lower.contains("locked") || lower.contains("disabled") || lower.contains("security reasons") {
                    return "账号可能被苹果锁定/禁用。先到 appleid.apple.com 按提示解锁，再回来登录。苹果原文（\(code)）：\(message)"
                }
                if lower.contains("session") && (lower.contains("expired") || lower.contains("invalid")) {
                    return "登录态已失效。去账号池重新登录这个 ID（材料会更新，不影响已签 App）再试。苹果原文（\(code)）：\(message)"
                }
                return "苹果服务器返回错误（\(code)）：\(message)。请截图本页发回。"
            case .badServerResponse(let reason, _):
                if reason.contains("503") || reason.contains("502") || reason.contains("504") {
                    return "苹果服务器繁忙（503），已自动换线路重试仍未成功。等几分钟再点登录；一直如此换个网络（关代理）再试。"
                }
                // reason 只含状态码/类型/键名，不含 payload，可展示
                return "苹果服务器响应异常：\(reason)。请截图本页 + 日志页发回。"
            case .missingKey(let key, _):
                return "苹果服务器响应缺字段（\(key)）。请截图本页 + 日志页发回。"
            case .invalidResponseFormat:
                return "苹果服务器响应异常（响应格式不符合预期）。请截图本页 + 日志页发回。"
            }
        }
        if let e = error as? AnisetteError {
            return "anisette 出问题：\(e.errorDescription ?? "\(e)")。检查网络后重试；一直如此请截图日志页发回。"
        }
        if let e = error as? URLError {
            return "网络请求失败（\(e.code.rawValue)）：\(e.localizedDescription)。检查 Wi-Fi/代理后重试。"
        }
        return "失败：\(error.localizedDescription)。请截图本页 + 日志页发回。"
    }

    // MARK: - 会话重建与按需描述文件（签名/续签用）

    /// 用存下的 dsid/token + 新鲜 anisette 重建门户会话，不用输密码；
    /// token 过期抛中文错，引导重新登录该 ID。
    func session(for record: AccountStore.Record) async throws -> Session {
        if record.tokenExpired {
            throw InstallFlowError.message("「\(AccountStore.maskedEmail(record.email))」登录态已过期。去账号池重新登录这个 ID（材料会更新，不影响已签 App），再回来续签。")
        }
        let anisette = try await Self.fetchAnisette()
        return Session(
            dsid: record.dsid,
            authToken: record.authToken,
            anisetteData: anisette,
            xcodeVersion: Self.xcodeVersion,
            expirationDate: record.tokenExpiration
        )
    }

    /// 查/建 App ID 并下载描述文件（主 App 与每个扩展各一份）。
    /// 登录态失效（1100 session expired / token 过期）时，先用记住的
    /// 密码静默重登刷新 token 再重试一次（0.5.7 两阶段：阶段 A 联网
    /// 准备不能因登录态失效卡死）；静默失败（要验证码/没记住密码）
    /// 才抛中文错引导去账号池重登。
    func profile(bundleID: String, name: String, record: AccountStore.Record) async throws -> ProvisioningProfile {
        // 同账号若刚静默刷新过，用钥匙串里更新的那份，避免重复重登
        let current = AccountStore.record(id: record.id).flatMap {
            $0.savedAt > record.savedAt ? $0 : nil
        } ?? record
        do {
            return try await profileOnce(bundleID: bundleID, name: name, record: current)
        } catch {
            guard Self.isSessionExpired(error) else { throw error }
            SharedLog.add("账号", "登录态已失效，尝试用记住的密码静默重登刷新")
            do {
                let fresh = try await silentRelogin(record: current)
                SharedLog.add("账号", "静默重登成功，登录态已刷新，继续申请描述文件")
                return try await profileOnce(bundleID: bundleID, name: name, record: fresh)
            } catch let retryError where !Self.isSessionExpired(retryError)
                    && !(retryError is InstallFlowError) {
                throw retryError
            } catch {
                throw InstallFlowError.message(
                    "登录态已失效，自动刷新没成功（可能需要输验证码，或没记住密码）。去账号池重新登录这个 ID（材料会更新，不影响已签 App），再回来重试。原始错误：\(String(describing: error))")
            }
        }
    }

    static func isSessionExpired(_ error: Error) -> Bool {
        if case ServerError.underlyingError(let code, let message) = error {
            let lower = message.lowercased()
            return code == 1100
                || (lower.contains("session") && (lower.contains("expired") || lower.contains("invalid")))
        }
        let raw = String(describing: error).lowercased()
        return raw.contains("登录态已过期") || raw.contains("session has expired")
    }

    /// 静默重登：记住的密码 + 新鲜 anisette 重新 authenticate，
    /// 只刷新 dsid/token/过期写回钥匙串，不动证书/团队/配对。
    /// 苹果要求验证码/账号修复时直接失败，交给用户去账号池手动登录。
    /// 单飞入口（#26）：同账号已有重登在跑就等同一结果，
    /// profile/fetch 并发不重复静默登录。
    private func silentRelogin(record: AccountStore.Record) async throws -> AccountStore.Record {
        if let existing = silentReloginTasks[record.id] {
            return try await existing.value
        }
        let generation = accountGenerations[record.id, default: 0]
        let task = Task { @MainActor in
            try await self.performSilentRelogin(
                record: record, generation: generation)
        }
        silentReloginTasks[record.id] = task
        defer { silentReloginTasks[record.id] = nil }
        return try await task.value
    }

    private func performSilentRelogin(record: AccountStore.Record,
                                      generation: Int) async throws -> AccountStore.Record {
        guard let saved = CredentialStore.load(),
              saved.email.caseInsensitiveCompare(record.email) == .orderedSame else {
            throw InstallFlowError.message("没有记住这个 ID 的密码，无法自动刷新登录态。")
        }
        let (anisette, refresher) = try await Self.fetchAnisetteWithRefresher()
        let auth = try await DeveloperPortal.shared.authenticate(
            appleID: record.email,
            password: saved.password,
            anisetteData: anisette,
            xcodeVersion: Self.xcodeVersion,
            machinePassword: nil,
            accountRepairHandler: { _, _ in .cancel },
            verificationHandler: { _ in .cancel },
            anisetteRefresher: refresher,
            stageHandler: { text in
                SharedLog.add("账号", "静默重登阶段：\(text)")
            }
        )
        // 保存前验存在+代次（#26）：重登期间账号被删/切主 ID，
        // 不写回、不复活；合并到最新记录保留 isPrimary 等新状态。
        guard accountGenerations[record.id, default: 0] == generation,
              var fresh = AccountStore.record(id: record.id) else {
            throw InstallFlowError.message(
                "这个 ID 已被移除或状态已变更，自动刷新结果未写回。去账号池确认后再试。")
        }
        fresh.dsid = auth.session.dsid
        fresh.authToken = auth.session.authToken
        fresh.tokenExpiration = auth.session.expirationDate
        fresh.savedAt = Date()
        try AccountStore.save(fresh)
        savedRecords = AccountStore.loadAll()
        return fresh
    }

    /// 拉取账号名下已注册的 App ID 明细（名称/Bundle ID/到期）。
    /// 苹果接口只给注册列表，不给「7 天已用额度」计数：列表条数
    /// 与额度不是一回事，界面如实分开写。登录态失效同样先静默
    /// 重登刷新再重试一次。
    func fetchAppIDs(record: AccountStore.Record) async throws -> [AppID] {
        let current = AccountStore.record(id: record.id).flatMap {
            $0.savedAt > record.savedAt ? $0 : nil
        } ?? record
        do {
            return try await fetchAppIDsOnce(record: current)
        } catch {
            guard Self.isSessionExpired(error) else { throw error }
            SharedLog.add("账号", "拉 App ID 明细时登录态失效，尝试静默重登刷新")
            do {
                let fresh = try await silentRelogin(record: current)
                return try await fetchAppIDsOnce(record: fresh)
            } catch let retryError where !Self.isSessionExpired(retryError)
                    && !(retryError is InstallFlowError) {
                throw retryError
            } catch {
                throw InstallFlowError.message(
                    "登录态已失效，自动刷新没成功（可能需要输验证码，或没记住密码）。去账号池重新登录这个 ID，再回来拉明细。原始错误：\(String(describing: error))")
            }
        }
    }

    private func fetchAppIDsOnce(record: AccountStore.Record) async throws -> [AppID] {
        guard let teamID = record.teamID else {
            throw InstallFlowError.message("账号材料缺团队信息，重新登录这个 ID。")
        }
        let team = Team(identifier: teamID, name: record.teamName ?? "",
                        type: TeamType(rawValue: record.teamTypeRaw ?? TeamType.free.rawValue) ?? .free)
        let session = try await session(for: record)
        let appIDs = try await DeveloperPortal.shared.fetchAppIDs(
            for: team, session: session)
        SharedLog.add("账号",
            "App ID 明细已拉取：\(appIDs.count) 个（\(AccountStore.maskedEmail(record.email))）")
        return appIDs.sorted {
            ($0.expirationDate ?? .distantFuture)
                < ($1.expirationDate ?? .distantFuture)
        }
    }

    private func profileOnce(bundleID: String, name: String, record: AccountStore.Record) async throws -> ProvisioningProfile {
        guard let teamID = record.teamID else {
            throw InstallFlowError.message("账号材料缺团队信息，重新登录这个 ID。")
        }
        let team = Team(identifier: teamID, name: record.teamName ?? "",
                        type: TeamType(rawValue: record.teamTypeRaw ?? TeamType.free.rawValue) ?? .free)
        let session = try await session(for: record)
        let appIDs = try await DeveloperPortal.shared.fetchAppIDs(for: team, session: session)
        let appID: AppID
        if let existing = appIDs.first(where: { $0.bundleIdentifier == bundleID }) {
            appID = existing
        } else {
            do {
                appID = try await DeveloperPortal.shared.addAppID(
                    withName: name, bundleIdentifier: bundleID, team: team, session: session)
            } catch {
                // 9401：Bundle ID 已被别的团队注册。抛类型化错误，
                // 签装流程据此自动改 Bundle ID 重试（见 SignInstallManager）。
                if Self.isBundleIDUnavailable(error) {
                    throw BundleIDConflictError(bundleID: bundleID)
                }
                throw error
            }
            SharedLog.add("账号", "App ID 已新建 \(bundleID)（\(AccountStore.maskedEmail(record.email))）")
        }
        return try await DeveloperPortal.shared.downloadProvisioningProfile(
            for: appID, deviceType: .iPhone, team: team, session: session)
    }

    /// 新鲜 anisette（节点默认预填；本机模式先备 ADI 库）。
    static func fetchAnisette() async throws -> AnisetteData {
        try await fetchAnisetteWithRefresher().data
    }

    /// 同上，并给出同 identity 的 refresher（登录/静默重登输码后
    /// 刷新 OTP 用，与 login() 内同款）。
    static func fetchAnisetteWithRefresher() async throws
        -> (data: AnisetteData, refresher: @Sendable () async throws -> AnisetteData) {
        AccountStore.ensureDefaultNodeVisible()
        var nodeURL = AccountStore.anisetteNodeURL
        var resolvedInfo: AnisetteDataManager.RemoteServerInfo?
        if nodeURL != nil {
            let resolved = try await resolveAnisetteNode()
            nodeURL = resolved.url; resolvedInfo = resolved.info
        }
        if nodeURL == nil {
            try await ADILibraryDownloader.ensureLibraries { _ in }
        }
        let scope: AccountStore.ADIScope = nodeURL.map { .remote($0) } ?? .local
        let identity = AccountStore.adiIdentity(scope: scope)
        let manager = AnisetteDataManager(mode: nodeURL.map { .remote(server: $0) } ?? .localODA(
            libsDir: ADILibraryDownloader.libsDirectory,
            provisioningDir: ADILibraryDownloader.provisioningDirectory
        ))
        let remoteInfo = resolvedInfo
        let refresher: @Sendable () async throws -> AnisetteData = {
            let (data, newBlob) = try await manager.fetchAnisetteData(
                identifier: identity.identifier,
                existingAdiBlob: AccountStore.adiIdentity(scope: scope).blob,
                remoteServerInfo: remoteInfo,
                forceRefresh: true
            )
            if let newBlob {
                AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
            }
            return data
        }
        do {
            let (data, newBlob) = try await manager.fetchAnisetteData(
                identifier: identity.identifier,
                existingAdiBlob: identity.blob,
                remoteServerInfo: remoteInfo,
                forceRefresh: true
            )
            if let newBlob {
                AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
            }
            return (data, refresher)
        } catch {
            let text = "\(error.localizedDescription)"
            if nodeURL != nil, text.contains("-45061"), identity.blob != nil {
                AccountStore.saveADIBlob(nil, identifier: identity.identifier, scope: scope)
                let (data, newBlob) = try await manager.fetchAnisetteData(
                    identifier: identity.identifier,
                    existingAdiBlob: nil,
                    remoteServerInfo: remoteInfo,
                    forceRefresh: true
                )
                if let newBlob {
                    AccountStore.saveADIBlob(newBlob, identifier: identity.identifier, scope: scope)
                }
                return (data, refresher)
            }
            throw error
        }
    }
}

extension AccountManager {
    /// 门户「Bundle ID 已被别的团队注册」判定。真实门户回 resultCode
    /// 9401（真机实测），vendored SideSign 的结果码表写的是旧码 35，
    /// 映射不到会以 ServerError 原样抛出，所以两条路都认。
    static func isBundleIDUnavailable(_ error: Error) -> Bool {
        if case DeveloperPortalError.bundleIdentifierUnavailable = error { return true }
        if case ServerError.underlyingError(let code, let message) = error {
            return code == 9401 || message.lowercased().contains("is not available")
        }
        return false
    }
}

/// Bundle ID 被别的团队占用（9401）。签装流程捕获后自动改 ID 重试；
/// 若最终仍失败，中文说明由 errorDescription 给出。
struct BundleIDConflictError: LocalizedError {
    let bundleID: String
    var errorDescription: String? {
        "Bundle ID「\(bundleID)」已被别的团队注册占用（苹果错误 9401），自动改名重试后仍未成功。换个 ID 签，或截图本页 + 日志页发回。"
    }
}

/// 签名/安装流程通用中文错误。
enum InstallFlowError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self { case .message(let text): return text }
    }
}
