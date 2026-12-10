/**
 *
 * @author daniel
 */
package securevault.server.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;





public final class ServicioMfaDecision {

    private static final long VIGENCIA_MS = 3 * 60 * 1000L;
    private static final int INTENTOS_MAXIMOS = 5;
    private static final byte[] CONTEXTO_HMAC =
            "SECUREVAULT-MFA-DECISION-1".getBytes(StandardCharsets.US_ASCII);

    private final EmisorCodigo emisor;
    private final byte[] llaveHmac;
    private final SecureRandom aleatorio = new SecureRandom();
    private final ConcurrentMap<String, DesafioDecision> desafios = new ConcurrentHashMap<>();

    public ServicioMfaDecision(ServicioMfaCorreo correo, byte[] llaveHmac) {
        this(Objects.requireNonNull(correo, "El servicio de correo es obligatorio.")
                ::enviarCodigoDecision, llaveHmac);
    }

    ServicioMfaDecision(EmisorCodigo emisor, byte[] llaveHmac) {
        this.emisor = Objects.requireNonNull(emisor, "El emisor del código es obligatorio.");
        if (llaveHmac == null || llaveHmac.length < 32) {
            throw new IllegalArgumentException("La llave HMAC del MFA debe medir al menos 32 bytes.");
        }
        this.llaveHmac = llaveHmac.clone();
    }

    public DesafioMfaCorreo enviarCodigo(Token sesion, byte[] huellaDecision, long ahoraEpochMs)
            throws GeneralSecurityException, SQLException, IOException {
        if (!esSesionValida(sesion, ahoraEpochMs)) {
            throw new IllegalArgumentException("Se requiere una sesión vigente de autorizador.");
        }
        if (huellaDecision == null || huellaDecision.length != 32) {
            throw new IllegalArgumentException("La huella de la decisión debe medir 32 bytes.");
        }
        limpiarExpirados(ahoraEpochMs);
        String id = UUID.randomUUID().toString();
        long vigencia = Math.min(VIGENCIA_MS, sesion.getExpiraEnMs() - ahoraEpochMs);
        long expiraEnMs = Math.addExact(ahoraEpochMs, vigencia);
        char[] codigo = generarCodigo();
        byte[] copiaHuella = huellaDecision.clone();
        byte[] codigoHmac = null;
        try {
            codigoHmac = calcularHmac(id, sesion, copiaHuella, codigo);
            DesafioDecision desafio = new DesafioDecision(sesion, copiaHuella, codigoHmac, expiraEnMs);
            desafios.put(id, desafio);
            try {
                emisor.enviar(sesion.getUsuarioId(), codigo);
            } catch (IOException | SQLException | RuntimeException | Error excepcion) {
                synchronized (desafio) {
                    quitarDesafio(id, desafio);
                }
                throw excepcion;
            }
            return new DesafioMfaCorreo(id, expiraEnMs);
        } finally {
            Arrays.fill(codigo, '\0');
            Arrays.fill(copiaHuella, (byte) 0);
            limpiar(codigoHmac);
        }
    }

    public boolean verificarCodigo(String desafioId, Token sesion, byte[] huellaDecision,
            char[] codigo, long ahoraEpochMs) throws GeneralSecurityException {
        byte[] copiaHuella = null;
        try {
            if (!esSesionValida(sesion, ahoraEpochMs) || desafioId == null
                    || desafioId.length() != 36 || huellaDecision == null
                    || huellaDecision.length != 32 || codigo == null) {
                return false;
            }
            copiaHuella = huellaDecision.clone();
            limpiarExpirados(ahoraEpochMs);
            DesafioDecision desafio = desafios.get(desafioId);
            if (desafio == null) {
                return false;
            }
            synchronized (desafio) {
                if (desafios.get(desafioId) != desafio
                        || ahoraEpochMs >= desafio.expiraEnMs
                        || desafio.intentos >= INTENTOS_MAXIMOS) {
                    quitarDesafio(desafioId, desafio);
                    return false;
                }
                if (desafio.usuarioId != sesion.getUsuarioId()
                        || !desafio.jtiSesion.equals(sesion.getJti())
                        || !MessageDigest.isEqual(desafio.huellaDecision, copiaHuella)) {
                    return false;
                }
                desafio.intentos++;
                byte[] hmacRecibido = null;
                try {
                    if (esCodigoValido(codigo)) {
                        hmacRecibido = calcularHmac(desafioId, sesion, copiaHuella, codigo);
                    }
                    if (hmacRecibido != null && MessageDigest.isEqual(desafio.codigoHmac, hmacRecibido)) {
                        quitarDesafio(desafioId, desafio);
                        return true;
                    }
                    if (desafio.intentos >= INTENTOS_MAXIMOS) {
                        quitarDesafio(desafioId, desafio);
                    }
                    return false;
                } finally {
                    limpiar(hmacRecibido);
                }
            }
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
            limpiar(copiaHuella);
        }
    }

    public void cancelarDesafio(String desafioId) {
        if (desafioId == null) {
            return;
        }
        DesafioDecision desafio = desafios.get(desafioId);
        if (desafio != null) {
            synchronized (desafio) {
                quitarDesafio(desafioId, desafio);
            }
        }
    }

    private static boolean esSesionValida(Token sesion, long ahoraEpochMs) {
        return sesion != null && ahoraEpochMs >= 0 && sesion.getUsuarioId() > 0
                && "AUTORIZADOR".equals(sesion.getRolCodigo())
                && sesion.getEmitidoEnMs() >= 0 && sesion.getEmitidoEnMs() <= ahoraEpochMs
                && sesion.getExpiraEnMs() > ahoraEpochMs && sesion.getJti() != null
                && sesion.getJti().matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    private char[] generarCodigo() {
        int numero = aleatorio.nextInt(1_000_000);
        char[] codigo = new char[6];
        for (int indice = codigo.length - 1; indice >= 0; indice--) {
            codigo[indice] = (char) ('0' + numero % 10);
            numero /= 10;
        }
        return codigo;
    }

    private byte[] calcularHmac(String id, Token sesion, byte[] huella, char[] codigo)
            throws GeneralSecurityException {
        byte[] idBytes = id.getBytes(StandardCharsets.US_ASCII);
        byte[] sesionBytes = sesion.getJti().getBytes(StandardCharsets.US_ASCII);
        byte[] material = new byte[CONTEXTO_HMAC.length + 4 + idBytes.length
                + 8 + 4 + sesionBytes.length + huella.length + codigo.length];
        try {
            ByteBuffer contenido = ByteBuffer.wrap(material);
            contenido.put(CONTEXTO_HMAC).putInt(idBytes.length).put(idBytes);
            contenido.putLong(sesion.getUsuarioId()).putInt(sesionBytes.length).put(sesionBytes);
            contenido.put(huella);
            for (char digito : codigo) {
                contenido.put((byte) digito);
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(llaveHmac, "HmacSHA256"));
            return mac.doFinal(material);
        } finally {
            limpiar(idBytes);
            limpiar(sesionBytes);
            limpiar(material);
        }
    }

    private static boolean esCodigoValido(char[] codigo) {
        if (codigo.length != 6) {
            return false;
        }
        for (char digito : codigo) {
            if (digito < '0' || digito > '9') {
                return false;
            }
        }
        return true;
    }

    private void limpiarExpirados(long ahoraEpochMs) {
        for (Map.Entry<String, DesafioDecision> entrada : desafios.entrySet()) {
            DesafioDecision desafio = entrada.getValue();
            synchronized (desafio) {
                if (ahoraEpochMs >= desafio.expiraEnMs) {
                    quitarDesafio(entrada.getKey(), desafio);
                }
            }
        }
    }

    private void quitarDesafio(String id, DesafioDecision desafio) {
        if (desafios.remove(id, desafio)) {
            limpiar(desafio.huellaDecision);
            limpiar(desafio.codigoHmac);
        }
    }

    private static void limpiar(byte[] contenido) {
        if (contenido != null) {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    interface EmisorCodigo {
        void enviar(long usuarioId, char[] codigo) throws SQLException, IOException;
    }

    private static final class DesafioDecision {
        private final long usuarioId;
        private final String jtiSesion;
        private final byte[] huellaDecision;
        private final byte[] codigoHmac;
        private final long expiraEnMs;
        private int intentos;

        private DesafioDecision(Token sesion, byte[] huellaDecision, byte[] codigoHmac, long expiraEnMs) {
            this.usuarioId = sesion.getUsuarioId();
            this.jtiSesion = sesion.getJti();
            this.huellaDecision = huellaDecision.clone();
            this.codigoHmac = codigoHmac.clone();
            this.expiraEnMs = expiraEnMs;
        }
    }
}
