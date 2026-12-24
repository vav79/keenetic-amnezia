package local.domset.monitor;

// One editor owns the candidate files and the short-lived HTTPS result.
// No edits go into the live record before login and model verification.
final class ProfileDraft {
    final String[] config, address, labels = {"","",""};
    final String savedPin;
    int route, generation;
    String verifiedPin="";
    private long checkedAt;

    ProfileDraft(boolean local,boolean awg,String lan,String vpn,String vpnAddress,
                 String alternate,String alternateAddress,String pin) {
        route=ClientTools.route(local,awg);
        address=new String[]{lan,vpnAddress,alternateAddress};
        config=new String[]{"",vpn,alternate};
        savedPin=pin;
    }
    void preferManagementIfMissing(boolean enrolled) {
        if (!enrolled && !config[ClientTools.VPN].isEmpty())select(ClientTools.VPN);
    }
    void invalidate() {
        generation++;
        verifiedPin="";
        checkedAt=0;
    }
    void select(int next) {
        if (next<0 || next>=config.length) throw new IllegalArgumentException();
        invalidate();
        route=next;
    }
    boolean stage(int slot,String file,String label,String ip,boolean amnezia) {
        if (slot==ClientTools.LAN || slot!=route || (slot==ClientTools.AWG && !amnezia)
            || file.trim().isEmpty() || !ClientTools.privateIP(ip)) return false;
        invalidate();
        config[slot]=file;
        labels[slot]=label;
        address[slot]=ip;
        return true;
    }
    String issue() {
        if (route==ClientTools.AWG && config[route].isEmpty())
            return "Выберите отдельный файл AmneziaWG для этого телефона.";
        String problem=ClientTools.profileIssue(route==ClientTools.LAN,config[route],address[0]);
        if (!problem.isEmpty())return problem;
        return ClientTools.privateIP(address[route]) ? "" : "Проверьте частный IPv4 панели.";
    }
    boolean confirm(int request,String pin,long now) {
        if (request!=generation || pin.isEmpty() || (!savedPin.isEmpty()&&!savedPin.equals(pin)))return false;
        verifiedPin=pin;
        checkedAt=now;
        return true;
    }
    boolean valid(long now) {
        return !verifiedPin.isEmpty() && now>=checkedAt && now-checkedAt<300000;
    }
}
