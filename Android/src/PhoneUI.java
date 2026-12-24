package local.domset.monitor;

import android.graphics.*;
import android.graphics.drawable.*;
import android.view.*;
import android.widget.*;
import java.util.*;
import org.json.*;

final class PhoneUI {
    final Home h;
    PhoneUI(Home activity) { h=activity; }
    int dp(int size) { return h.dp(size); }
    int width() { return h.getResources().getConfiguration().screenWidthDp; }
    float scale() { return h.getResources().getConfiguration().fontScale; }
    boolean roomy() { return width() >= 360 && scale() <= 1.15f; }
    void center(TextView text) { text.setGravity(Gravity.CENTER); }
    GradientDrawable surface() {
        GradientDrawable d=h.bg(h.PAPER,14);
        d.setStroke(Math.max(dp(1)/2,1),h.LINE);
        return d;
    }
    StateListDrawable field() {
        StateListDrawable states=new StateListDrawable();
        GradientDrawable on=h.bg(h.PAPER,11), off=h.bg(h.PAPER,11);
        on.setStroke(dp(2),h.TEAL);
        off.setStroke(dp(1),h.EDGE);
        states.addState(new int[]{android.R.attr.state_focused},on);
        states.addState(new int[0],off);
        return states;
    }
    Drawable vector(int id,int color,int size) {
        Drawable d=h.getDrawable(id).mutate();
        d.setTint(color);
        d.setBounds(0,0,dp(size),dp(size));
        return d;
    }
    void icon(TextView v,int id,int color) {
        v.setCompoundDrawablesRelative(vector(id,color,19),null,null,null);
        v.setCompoundDrawablePadding(dp(7));
    }
    void fold(Button b,boolean expanded) {
        b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        b.setTextSize(14);
        b.setPadding(dp(12),dp(6),dp(12),dp(6));
        b.setCompoundDrawablePadding(dp(6));
        b.setCompoundDrawablesRelative(null,null,vector(expanded?R.drawable.ds_up:R.drawable.ds_down,h.TEAL,17),null);
    }
    void logo(LinearLayout parent) {
        ImageView mark=new ImageView(h);
        mark.setImageResource(R.drawable.ic_domset);
        mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(64),dp(64));
        lp.gravity=Gravity.CENTER_HORIZONTAL;
        lp.setMargins(0,dp(width()>550?6:38),0,dp(9));
        parent.addView(mark,lp);
    }
    void expand(View view) {
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);
        lp.gravity=Gravity.CENTER_VERTICAL;
        view.setLayoutParams(lp);
    }
    void rule(LinearLayout parent) {
        View divider=new View(h);
        divider.setBackgroundColor(h.LINE);
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,Math.max(1,dp(1)/2));
        p.setMargins(0,dp(7),0,dp(7));
        parent.addView(divider,p);
    }
    Button iconButton(LinearLayout parent,int id,String label,Runnable click) {
        Button b=h.button(parent,"",false,click);
        b.setPadding(0,0,0,0);
        b.setContentDescription(label);
        b.setTooltipText(label);
        b.setGravity(Gravity.CENTER);
        b.setCompoundDrawablesRelative(null,vector(id,h.TEAL,22),null,null);
        b.setPadding(0,dp(13),0,dp(13));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(dp(48),dp(48));
        p.setMargins(dp(8),0,0,0);
        b.setLayoutParams(p);
        return b;
    }
    void header(boolean detail) {
        LinearLayout bar=h.group(h.root,true);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        if(detail) {
            Button back=h.button(bar,"К объектам",false,()->{h.index=-1; h.page=0; h.render();});
            icon(back,R.drawable.ds_back,h.TEAL);
        } else {
            ImageView image=new ImageView(h);
            image.setImageResource(R.drawable.ic_domset);
            image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            bar.addView(image,new LinearLayout.LayoutParams(dp(38),dp(38)));
            LinearLayout title=h.group(bar,false);
            expand(title);
            title.setPadding(dp(10),0,0,0);
            h.text(title,"ДомСеть",20,h.INK).setPadding(0,0,0,0);
            h.text(title,"Центр управления",12,h.MUTED).setPadding(0,0,0,0);
        }
        if(!detail && h.page==0) iconButton(bar,R.drawable.ds_add,"Добавить объект",()->h.edit(null));
        h.lockButton=iconButton(bar,R.drawable.ds_lock,"Заблокировать",()->h.lock(false));
    }
    void navButton(String name,int icon,boolean selected,Runnable callback) {
        Button b=h.button(h.nav,name,false,callback);
        b.setTextSize(13);
        b.setSelected(selected);
        b.setStateDescription(selected?"Выбрано":null);
        b.setTextColor(selected?h.TEAL:h.MUTED);
        b.setCompoundDrawables(null,vector(icon,selected?h.TEAL:h.MUTED,22),null,null);
        b.setCompoundDrawablePadding(dp(3));
        b.setPadding(dp(2),dp(7),dp(2),dp(7));
        b.setMinHeight(dp(58));
        StateListDrawable states=new StateListDrawable();
        GradientDrawable focus=h.bg(h.SOFT,12);
        focus.setStroke(dp(2),h.TEAL);
        states.addState(new int[]{android.R.attr.state_focused},focus);
        states.addState(new int[]{android.R.attr.state_pressed},h.bg(h.DOWN,12));
        states.addState(new int[0],h.bg(selected?h.SOFT:h.PAPER,12));
        b.setBackground(states);
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-1,1);
        p.setMargins(dp(4),dp(5),dp(4),dp(5));
        b.setLayoutParams(p);
    }
    void navigation(boolean router) {
        h.nav.removeAllViews();
        h.nav.setVisibility(View.VISIBLE);
        String[] names=router?new String[]{"Сводка","VPN","Устройства"}:
            new String[]{"Объекты","Защита","Места","Ещё"};
        int[] icons=router?new int[]{R.drawable.ds_router,R.drawable.ds_vpn,R.drawable.ds_clients}:
            new int[]{R.drawable.ds_grid,R.drawable.ds_shield,R.drawable.ds_globe,R.drawable.ds_more};
        for(int i=0;i<names.length;i++) {
            final int choice=i;
            navButton(names[i],icons[i],(router?h.tab:h.page)==i,()->{
                if ((router?h.tab:h.page)==choice) { h.scroll.smoothScrollTo(0,0); return; }
                if(router) h.tab=choice; else h.page=choice;
                h.render();
            });
        }
    }
    void navEnabled(boolean enabled) {
        for(int i=0;i<h.nav.getChildCount();i++) h.nav.getChildAt(i).setEnabled(enabled);
    }

    final class Metric {
        final TextView big,small;
        final LinearLayout box;
        final String label;
        Metric(LinearLayout row,String title,int icon) {
            label=title;
            box=h.group(row,false);
            box.setBackground(surface());
            box.setPadding(dp(12),dp(10),dp(10),dp(10));
            LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-1,1);
            p.setMargins(dp(4),dp(4),dp(4),dp(4));
            box.setLayoutParams(p);
            TextView t=h.text(box,title,13,h.MUTED);
            icon(t,icon,h.MUTED);
            t.setPadding(0,0,0,0);
            big=h.text(box,"—",21,h.INK);
            big.setAccessibilityHeading(false);
            big.setPadding(0,dp(2),0,dp(1));
            small=h.text(box,"",12,h.MUTED);
            small.setPadding(0,0,0,0);
            box.setScreenReaderFocusable(true);
        }
        void set(String number,String desc) {
            big.setText(number);
            small.setText(desc);
            small.setVisibility(desc.isEmpty()?View.GONE:View.VISIBLE);
        }
    }
    Metric[] metrics(String[] names,int[] icons) {
        int cols=SiteMap.columns(width(),scale());
        Metric[] values=new Metric[4];
        LinearLayout row=null;
        for(int i=0;i<4;i++) {
            if(i%cols==0) {
                row=h.group(h.root,true);
                row.setBaselineAligned(false);
                ((LinearLayout.LayoutParams)row.getLayoutParams()).setMargins(-dp(4),0,-dp(4),0);
            }
            values[i]=new Metric(row,names[i],icons[i]);
        }
        return values;
    }
    TextView fact(LinearLayout card,int icon,String key) {
        boolean wide=roomy();
        LinearLayout row=h.group(card,wide);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setScreenReaderFocusable(true);
        TextView label=h.text(row,key,14,h.MUTED);
        icon(label,icon,h.MUTED);
        TextView value=h.text(row,"",14,h.INK);
        value.setTypeface(Typeface.create("sans-serif-medium",0));
        if(wide) {
            expand(label);
            expand(value);
            value.setGravity(Gravity.END);
        } else value.setPadding(dp(26),0,0,dp(6));
        return value;
    }
    TextView title(LinearLayout panel,String name,int icon) {
        TextView title=h.text(panel,name,18,h.INK);
        icon(title,icon,h.TEAL);
        return title;
    }
    void line(LinearLayout parent,String name,String value,String detail,int id,boolean ok) {
        LinearLayout row=h.group(parent,roomy());
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView title=h.text(row,name,15,h.INK);
        title.setTypeface(Typeface.create("sans-serif-medium",0));
        icon(title,id,ok?h.TEAL:h.MUTED);
        if(roomy()) expand(title);
        TextView badge=h.text(row,value,13,ok?h.TEAL:h.MUTED);
        badge.setPadding(dp(9),dp(4),dp(9),dp(4));
        badge.setBackground(h.bg(ok?h.SOFT:h.BG,14));
        badge.setMaxWidth(dp(135));
        if(!detail.isEmpty()) h.text(parent,detail,13,h.MUTED);
    }
}
