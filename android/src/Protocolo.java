package ar.pablo.controlpc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.json.JSONException;
import org.json.JSONObject;

/** Comunicación con la PC. No depende de la interfaz, así se puede probar aparte. */
final class Protocolo {
    static final int PUERTO = 8766;

    private static final java.util.Map<String, SSLSocketFactory> FABRICAS =
            new java.util.concurrent.ConcurrentHashMap<String, SSLSocketFactory>();

    /** TLS que solo acepta la clave esperada. Sin ella (al buscar) acepta y luego se compara. */
    private static SSLSocketFactory fabrica(final byte[] esperada) throws GeneralSecurityException {
        String id = esperada == null ? "" : huella(esperada);
        SSLSocketFactory f = FABRICAS.get(id);
        if (f != null) return f;
        X509TrustManager solo = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] c, String tipo) throws CertificateException {
                throw new CertificateException();
            }

            @Override
            public void checkServerTrusted(X509Certificate[] c, String tipo) throws CertificateException {
                if (c == null || c.length == 0 || (esperada != null
                        && !MessageDigest.isEqual(c[0].getPublicKey().getEncoded(), esperada))) {
                    throw new CertificateException("No es la PC vinculada");
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLContext contexto = SSLContext.getInstance("TLS");
        contexto.init(null, new TrustManager[] {solo}, null);
        f = contexto.getSocketFactory();
        FABRICAS.put(id, f);
        return f;
    }

    static final class Respuesta {
        byte[] clave;
        int codigo;
        JSONObject datos;
    }

    static final class Pc {
        String direccion;
        byte[] clave;
    }

    static Respuesta pedir(String direccion, byte[] esperada, String ruta, String cuerpo, String encabezado,
            String valor, int espera) throws IOException, JSONException, GeneralSecurityException {
        HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + direccion + ":" + PUERTO + ruta)
                .openConnection(java.net.Proxy.NO_PROXY);
        try {
            c.setSSLSocketFactory(fabrica(esperada));
            c.setHostnameVerifier(new HostnameVerifier() {
                @Override
                public boolean verify(String host, SSLSession sesion) {
                    return true; // la identidad se comprueba por la clave, no por el nombre
                }
            });
            c.setConnectTimeout(espera);
            c.setReadTimeout(Math.max(espera, 2000));
            c.setInstanceFollowRedirects(false);
            if (encabezado != null) c.setRequestProperty(encabezado, valor);
            if (cuerpo != null) {
                c.setDoOutput(true);
                c.setRequestMethod("POST");
                OutputStream o = c.getOutputStream();
                o.write(cuerpo.getBytes(StandardCharsets.UTF_8));
                o.close();
            }
            Respuesta r = new Respuesta();
            r.codigo = c.getResponseCode();
            r.clave = c.getServerCertificates()[0].getPublicKey().getEncoded();
            InputStream i = r.codigo < 400 ? c.getInputStream() : c.getErrorStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] parte = new byte[1024];
            for (int n; i != null && (n = i.read(parte)) > 0 && b.size() < 8192; ) b.write(parte, 0, n);
            r.datos = new JSONObject(b.toString("UTF-8"));
            return r;
        } finally {
            c.disconnect();
        }
    }

    /** Devuelve la PC si responde y demuestra tener la clave privada; si no, null. */
    static Pc saludar(String direccion, byte[] claveEsperada, Base base, int espera) {
        try {
            byte[] azar = new byte[16];
            new SecureRandom().nextBytes(azar);
            String reto = huella(azar).substring(0, 32);
            Respuesta r = pedir(direccion, claveEsperada, "/hola?reto=" + reto, null, null, null, espera);
            if (r.codigo != 200 || !"control-pc".equals(r.datos.optString("app"))) return null;
            byte[] clave = base.leer(r.datos.getString("clave"));
            if (!MessageDigest.isEqual(clave, r.clave)) return null;
            if (claveEsperada != null && !MessageDigest.isEqual(clave, claveEsperada)) return null;
            PublicKey publica = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(clave));
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(publica);
            s.update(("hola:" + reto).getBytes(StandardCharsets.UTF_8));
            if (!s.verify(base.leer(r.datos.getString("firma")))) return null;
            Pc pc = new Pc();
            pc.direccion = direccion;
            pc.clave = clave;
            return pc;
        } catch (IOException | JSONException | GeneralSecurityException | IllegalArgumentException e) {
            return null;
        }
    }

    /** Recorre las direcciones en paralelo y devuelve la primera PC válida. */
    static Pc buscar(List<String> direcciones, final byte[] claveEsperada, final Base base) {
        ExecutorService hilos = Executors.newFixedThreadPool(48);
        ExecutorCompletionService<Pc> cola = new ExecutorCompletionService<Pc>(hilos);
        List<Future<Pc>> tareas = new ArrayList<Future<Pc>>();
        for (final String d : direcciones) {
            tareas.add(cola.submit(new Callable<Pc>() {
                @Override
                public Pc call() {
                    return saludar(d, claveEsperada, base, 700);
                }
            }));
        }
        try {
            for (int i = 0; i < tareas.size(); i++) {
                Pc pc = cola.take().get();
                if (pc != null) return pc;
            }
        } catch (Exception e) {
            return null;
        } finally {
            hilos.shutdownNow();
        }
        return null;
    }

    /** Direcciones de la subred del celular (como máximo una /22). */
    static List<String> subred(byte[] ip, int prefijo) {
        int propia = ((ip[0] & 255) << 24) | ((ip[1] & 255) << 16) | ((ip[2] & 255) << 8) | (ip[3] & 255);
        int bits = 32 - Math.max(22, Math.min(prefijo, 30));
        int red = propia & (-1 << bits);
        List<String> lista = new ArrayList<String>();
        for (int i = 1; i < (1 << bits) - 1; i++) {
            int a = red + i;
            if (a != propia) lista.add((a >>> 24) + "." + ((a >>> 16) & 255) + "." + ((a >>> 8) & 255) + "." + (a & 255));
        }
        return lista;
    }

    static String huella(byte[] datos) {
        try {
            StringBuilder s = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256").digest(datos)) s.append(String.format("%02x", b & 255));
            return s.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String codigo(byte[] clavePc) {
        String h = huella(clavePc).substring(0, 8).toUpperCase(java.util.Locale.ROOT);
        return h.substring(0, 4) + "-" + h.substring(4);
    }

    /** Base64 distinto en Android y en la PC de pruebas. */
    interface Base {
        byte[] leer(String texto);
        String escribir(byte[] datos);
    }
}
