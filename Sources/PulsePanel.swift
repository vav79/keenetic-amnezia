import SwiftUI

struct PulsePanel:View{
    let pulse:NetworkPulse
    var body:some View {
        VStack(alignment:.leading,spacing:10){
            DisclosureGroup("События · "+String(pulse.Events?.count ?? 0)){
                VStack(alignment:.leading,spacing:8) {
                    Text("До 50 изменений, замеченных во время опросов на этом устройстве.").font(.callout).foregroundStyle(.secondary)
                    Text((pulse.Events ?? []).joined(separator:"\n")).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                }.frame(maxWidth:.infinity,alignment:.leading).padding(.top,8)
            }
            DisclosureGroup("Трафик · "+timestamp(Date(timeIntervalSince1970:Double(pulse.At)))) {
                VStack(alignment:.leading,spacing:8) {
                    Text("RX · принято, TX · передано. Счётчики устройств и VPN могут пересекаться.").font(.callout).foregroundStyle(.secondary)
                    Text(pulse.Usage).monospacedDigit().textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                }.frame(maxWidth:.infinity,alignment:.leading).padding(.top,8)
            }
        }.panel()
    }
}
