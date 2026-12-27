import Cocoa
import WebKit
// Страница в WebKit держит HTTP/3 и раз в секунду пишет, ответил ли сервер.
setbuf(stdout, nil)
final class H: NSObject, WKScriptMessageHandler { func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) { print("\(Int(Date().timeIntervalSince1970)) web \(m.body)") } }
let app = NSApplication.shared; app.setActivationPolicy(.accessory)
let cfg = WKWebViewConfiguration(); cfg.userContentController.add(H(), name: "log")
cfg.userContentController.addUserScript(WKUserScript(source: """
setInterval(async()=>{const c=new AbortController();setTimeout(()=>c.abort(),900);try{const r=await fetch('/cdn-cgi/trace?'+Math.random(),{cache:'no-store',signal:c.signal});const t=await r.text();webkit.messageHandlers.log.postMessage('ok '+(t.match(/http=.*/)||[''])[0])}catch(e){webkit.messageHandlers.log.postMessage('fail')}},1000)
""", injectionTime: .atDocumentEnd, forMainFrameOnly: true))
let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 400), styleMask: [.titled], backing: .buffered, defer: false)
let v = WKWebView(frame: w.contentView!.bounds, configuration: cfg); w.contentView!.addSubview(v); w.orderFrontRegardless()
v.load(URLRequest(url: URL(string: "https://one.one.one.one/cdn-cgi/trace")!))
DispatchQueue.main.asyncAfter(deadline: .now() + 3) { v.reload() }
app.run()
