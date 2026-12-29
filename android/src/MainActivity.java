package ar.pablo.controlpc;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private static final String ALIAS = "control-pc";
    private static final String DONACION = "https://cafecito.app/mpablo2011";
    private final ExecutorService cola = Executors.newSingleThreadExecutor(); // las órdenes salen en orden
    private WebView web;
    private SharedPreferences datos;
    private volatile Protocolo.Pc pc;

    private final Protocolo.Base base = new Protocolo.Base() {
        @Override
        public byte[] leer(String texto) {
            return Base64.decode(texto, Base64.DEFAULT);
        }

        @Override
        public String escribir(byte[] b) {
            return Base64.encodeToString(b, Base64.NO_WRAP);
        }
    };

    @Override
    protected void onCreate(Bundle estado) {
        super.onCreate(estado);
        datos = getPreferences(MODE_PRIVATE);
        web = new WebView(this);
        web.setBackgroundColor(0xff0b0d10);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.setWebChromeClient(new WebChromeClient()); // muestra las confirmaciones
        web.setWebViewClient(new WebViewClient() {
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest pedido) {
                return true; // solo se muestra la pantalla incluida en la app
            }
        });
        web.addJavascriptInterface(new Puente(), "App");
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    @Override
    protected void onDestroy() {
        cola.shutdownNow();
        super.onDestroy();
    }

    private byte[] clavePc() {
        String texto = datos.getString("clavePc", null);
        return texto == null ? null : base.leer(texto);
    }

    private KeyStore llavero() throws Exception {
        KeyStore k = KeyStore.getInstance("AndroidKeyStore");
        k.load(null);
        if (!k.containsAlias(ALIAS)) {
            // La clave privada queda en el almacén seguro de Android y no se puede extraer
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            g.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build());
            g.generateKeyPair();
        }
        return k;
    }

    private List<String> direcciones() throws Exception {
        List<String> lista = new ArrayList<String>();
        for (NetworkInterface red : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!red.isUp() || !red.getName().startsWith("wlan")) continue;
            for (InterfaceAddress a : red.getInterfaceAddresses()) {
                if (a.getAddress() instanceof Inet4Address) {
                    lista.addAll(Protocolo.subred(a.getAddress().getAddress(), a.getNetworkPrefixLength()));
                }
            }
        }
        return lista;
    }

    /** Prueba la última dirección y, si no responde, busca en toda la red. */
    private Protocolo.Pc encontrar() throws Exception {
        byte[] esperada = clavePc();
        String ultima = datos.getString("direccion", null);
        Protocolo.Pc p = ultima == null ? null : Protocolo.saludar(ultima, esperada, base, 1200);
        if (p == null) p = Protocolo.buscar(direcciones(), esperada, base);
        if (p != null) datos.edit().putString("direccion", p.direccion).apply();
        return p;
    }

    private void responder(final String funcion, final JSONObject valor) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                web.evaluateJavascript(funcion + "(" + valor + ")", null);
            }
        });
    }

    private JSONObject objeto(Object... pares) {
        JSONObject o = new JSONObject();
        try {
            for (int i = 0; i < pares.length; i += 2) o.put((String) pares[i], pares[i + 1]);
        } catch (org.json.JSONException e) {
            throw new IllegalStateException(e);
        }
        return o;
    }

    private void conectar() {
        try {
            pc = encontrar();
            responder("alConectar", objeto("encontrada", pc != null, "vinculado", clavePc() != null,
                    "codigo", pc == null ? "" : Protocolo.codigo(pc.clave)));
        } catch (Exception e) {
            responder("alConectar", objeto("encontrada", false, "vinculado", clavePc() != null));
        }
    }

    private class Puente {
        @JavascriptInterface
        public void conectar() {
            cola.execute(new Runnable() {
                @Override
                public void run() {
                    MainActivity.this.conectar();
                }
            });
        }

        @JavascriptInterface
        public void direccion(final String texto) {
            if (texto == null || !texto.trim().matches("[0-9.]{7,15}")) return;
            datos.edit().putString("direccion", texto.trim()).apply();
        }

        @JavascriptInterface
        public boolean vinculado() {
            return clavePc() != null;
        }

        @JavascriptInterface
        public void vincular(final String pin) {
            cola.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (pc == null) pc = encontrar();
                        if (pc == null) throw new java.io.IOException();
                        String publica = base.escribir(llavero().getCertificate(ALIAS).getPublicKey().getEncoded());
                        Protocolo.Respuesta r = Protocolo.pedir(pc.direccion, pc.clave, "/vincular",
                                objeto("clave", publica).toString(), "X-Pin", pin, 2000);
                        if (r.codigo == 200) datos.edit().putString("clavePc", base.escribir(pc.clave)).apply();
                        responder("alVincular", objeto("ok", r.codigo == 200, "error", r.datos.optString("error")));
                    } catch (Exception e) {
                        responder("alVincular", objeto("ok", false, "error", "Sin conexión con la PC"));
                    }
                }
            });
        }

        @JavascriptInterface
        public void donar() {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(DONACION)));
            } catch (android.content.ActivityNotFoundException e) {
                // sin navegador instalado no hay nada que abrir
            }
        }

        @JavascriptInterface
        public void recargar() {
            // location.reload() lo frena el bloqueo de navegación; la app sí puede recargar
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    web.reload();
                }
            });
        }

        @JavascriptInterface
        public void olvidar() {
            datos.edit().remove("clavePc").apply();
            pc = null;
            conectar();
        }

        @JavascriptInterface
        public void enviar(final String accion, final int pedido) {
            cola.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        Protocolo.Respuesta r = orden(accion);
                        responder("alEnviar", objeto("pedido", pedido, "codigo", r.codigo,
                                "error", r.datos.optString("error")));
                    } catch (Exception e) {
                        pc = null;
                        responder("alEnviar", objeto("pedido", pedido, "codigo", 0, "error", "Sin conexión con la PC"));
                    }
                }
            });
        }

        private Protocolo.Respuesta orden(String accion) throws Exception {
            // Solo se firman órdenes para una PC que demostró ser la vinculada
            if (clavePc() == null) throw new IllegalStateException();
            if (pc == null) pc = encontrar();
            if (pc == null) throw new java.io.IOException();
            long n = Math.max(System.currentTimeMillis(), datos.getLong("n", 0) + 1);
            datos.edit().putLong("n", n).apply();
            String cuerpo = objeto("id", Protocolo.huella(llavero().getCertificate(ALIAS).getPublicKey().getEncoded()),
                    "pc", Protocolo.huella(pc.clave), "n", n, "accion", accion).toString();
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign((PrivateKey) llavero().getKey(ALIAS, null));
            s.update(cuerpo.getBytes("UTF-8"));
            return Protocolo.pedir(pc.direccion, pc.clave, "/orden", cuerpo, "X-Firma", base.escribir(s.sign()), 1500);
        }
    }
}
