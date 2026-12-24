import Combine
import SwiftUI
import AppKit
import LocalAuthentication
import Security

enum PINVault {
    static let query:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"local.domset.monitor.pin.v1",kSecAttrAccount as String:"local-lock",kSecAttrSynchronizable as String:false]
    static func load()throws->PINRecord?{
        var item:CFTypeRef?
        var q=query;q[kSecReturnData as String]=true
        let status=SecItemCopyMatching(q as CFDictionary,&item)
        if status==errSecItemNotFound{return nil}
        guard status==errSecSuccess,let d=item as? Data else {throw Problem.locked}
        return try JSONDecoder().decode(PINRecord.self,from:d)
    }
    static func save(_ entry:PINRecord,create:Bool=false)throws {
        let data=try JSONEncoder().encode(entry)
        var q=query
        q[kSecValueData as String]=data
        q[kSecAttrAccessible as String]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecAttrLabel as String]="ДомСеть · Защита приложения"
        let status = create ? SecItemAdd(q as CFDictionary,nil) : SecItemUpdate(query as CFDictionary,[kSecValueData as String:data] as CFDictionary)
        guard status==errSecSuccess else {throw Problem.keychain}
    }
}
@MainActor final class SessionGate:ObservableObject{
    @Published var model:Overview?
    @Published var changing=false
    @Published var lockID=UUID()
    private var last=Date()
    private var monitor:Any?
    var showSecurityOnce = CommandLine.arguments.contains("--security-summary")
    var context:LAContext?
    init(){
        monitor=NSEvent.addLocalMonitorForEvents(matching:[.keyDown,.leftMouseDown,.rightMouseDown,.scrollWheel]){[weak self] event in self?.last=Date();return event}
    }
    func lock(_ change:Bool=false){
        context?.invalidate();context=nil
        if let m=model{ m.stopReads(); for site in m.sites {m.reset(site)} }
        changing=change;model=nil;lockID=UUID()
    }
    func open(){changing=false;last=Date();model=Overview()}
    func tick(){if model != nil && Date().timeIntervalSince(last)>300 {lock()}}
}
struct LockScreen:View {
    @ObservedObject var gate:SessionGate
    @LocalState private var entry:PINRecord?
    @LocalState private var loaded=false
    @LocalState private var pin=""
    @LocalState private var old=""
    @LocalState private var repeatPin=""
    @LocalState private var bio=false
    @LocalState private var waiting=false
    @LocalState private var hint=""
    @FocusState private var focus:Int?
    private var setup:Bool{entry==nil || gate.changing}
    private var touchAvailable:Bool {LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,error:nil)}
    private func clean(_ s:String)->String{String(s.filter{$0.isASCII && $0.isNumber}.prefix(5))}
    private func load(){
        do { entry=try PINVault.load();bio=entry?.useTouch==true;loaded=true;hint="";focus=gate.changing ? 0:1 }
        catch{loaded=false;hint="Разблокируйте Связку ключей для входа."}
    }
    private func submit(){
        guard !waiting,loaded else{return}
        defer{old="";pin="";repeatPin="";focus=gate.changing ? 0:1}
        do{
            if setup && (!PINRecord.valid(pin) || pin != repeatPin){hint="Введите одинаковые PIN-коды из пяти цифр.";return}
            if var profile=entry {
                guard profile.retry<=Date() else{hint="Повторите через \(Int(ceil(profile.retry.timeIntervalSinceNow))) с.";return}
                let good=try profile.check(gate.changing ? old:pin)
                try PINVault.save(profile);entry=profile
                guard good else {hint=profile.failures>=5 ? "Слишком много попыток. Действует временная блокировка.":"Неверный PIN.";return}
            }
            if setup {try PINVault.save(PINRecord(pin:pin,touch:bio && touchAvailable),create:entry==nil)}
            gate.open()
        }catch{hint="Проверьте PIN и доступ к Связке ключей."}
    }
    private func biometric(){
        let ctx=LAContext();ctx.localizedFallbackTitle=""
        guard entry?.useTouch==true,!setup,touchAvailable,!waiting else{return}
        gate.context=ctx;waiting=true
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,localizedReason:"Войти в ДомСеть"){ok,_ in
            Task{@MainActor in
                guard gate.context === ctx else{return}
                waiting=false;gate.context=nil
                if ok{pin="";gate.open()}else{hint="Touch ID недоступен. Введите PIN."}
            }
        }
    }
    var body:some View {
        VStack(spacing:18){
            Image(systemName:"lock.shield.fill").font(.system(size:44)).foregroundStyle(teal)
            Text("ДомСеть").font(.largeTitle.bold())
            if loaded{
                Text(gate.changing ? "Изменить PIN и Touch ID":setup ? "Создайте PIN из пяти цифр":"Введите PIN").font(.headline)
                if gate.changing{SecureField("Текущий PIN",text:$old).focused($focus,equals:0).onChange(of:old){_,v in old=clean(v)}}
                SecureField(setup ? "Новый PIN":"PIN",text:$pin).focused($focus,equals:1).onChange(of:pin){_,v in pin=clean(v)}
                if setup{
                    SecureField("Повторите PIN",text:$repeatPin).focused($focus,equals:2).onChange(of:repeatPin){_,v in repeatPin=clean(v)}
                    if touchAvailable{Toggle("Разрешить вход по Touch ID",isOn:$bio)}
                }
                Button(setup ? "Сохранить и войти":"Войти"){submit()}.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(waiting || pin.count != 5 || (setup && repeatPin.count != 5) || (gate.changing && old.count != 5))
                if !setup && entry?.useTouch==true && touchAvailable{Button("Войти по Touch ID",systemImage:"touchid"){biometric()}.disabled(waiting)}
                if gate.changing{Button("Назад ко входу"){gate.changing=false;old="";pin="";repeatPin="";load()}}
            }else{Button("Повторить"){load()}}
            if !hint.isEmpty{Text(hint).font(.callout).foregroundStyle(.orange)}
        }.controlSize(.large).textFieldStyle(.roundedBorder).padding(36).frame(width:380)
        .background(.regularMaterial,in:RoundedRectangle(cornerRadius:24))
        .frame(maxWidth:.infinity,maxHeight:.infinity).background(LinearGradient(colors:[Color(nsColor:.windowBackgroundColor),teal.opacity(0.09)],startPoint:.topLeading,endPoint:.bottomTrailing).background(Color(nsColor:.windowBackgroundColor))).tint(teal).privacySensitive().onAppear{load()}
    }
}
struct GateRoot:View{
    @ObservedObject var gate:SessionGate
    let clock=Timer.publish(every:10,on:.main,in:.common).autoconnect()
    var body:some View{
        Group{
            if let model=gate.model{Dashboard().environmentObject(model).environmentObject(gate)}
            else{LockScreen(gate:gate).id(gate.lockID)}
        }.frame(minWidth:950,minHeight:605)
          .onReceive(clock){_ in gate.tick()}
          .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.willSleepNotification)){_ in gate.lock()}
          .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.sessionDidResignActiveNotification)){_ in gate.lock()}
          .onReceive(DistributedNotificationCenter.default().publisher(for:Notification.Name("com.apple.screenIsLocked"))){_ in gate.lock()}
          .onDisappear{gate.lock()}
    }
}
