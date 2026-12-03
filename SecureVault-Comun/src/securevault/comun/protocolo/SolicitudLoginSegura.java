package securevault.comun.protocolo;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Objects;

import securevault.comun.cifrado.CifradorAesGcm;
import securevault.comun.cifrado.ExcepcionCifrado;

/**
 * Construye una petición de inicio de sesión sin colocar la contraseña ni
 * el código MFA como texto claro en los campos de {@link Mensaje}.
 *
 * El formato cifrado es:
 * [longitud usuario][usuario UTF-8]
 * [longitud contraseña][contraseña UTF-8]
 * [longitud MFA][código MFA UTF-8]
 *
 * El extremo que descifra debe usar exactamente este formato y limpiar las
 * matrices de contraseña y MFA después de verificarlas.
 */
public final class SolicitudLoginSegura {

    /** Campo Base64 que contiene el paquete completo cifrado AES-GCM. */
    public static final String CAMPO_CREDENCIALES_CIFRADAS =
            "credencialesCifradas";

    private static final int MAX_USUARIO_BYTES = 128;
    private static final int MAX_CONTRASENA_BYTES = 1024;
    private static final int DIGITOS_MFA = 6;

    private final CifradorAesGcm cifrador;

    /**
     * Crea la fábrica de solicitudes con un cifrador AES-GCM.
     */
    public SolicitudLoginSegura() {
        this.cifrador = new CifradorAesGcm();
    }

    /**
     * Construye el mensaje de inicio de sesión.
     *
     * Este método consume y limpia las matrices de contraseña y MFA recibidas.
     * La llave AES pertenece al canal seguro y no se limpia aquí.
     *
     * @param usuario identificador de la cuenta
     * @param contrasena contraseña en una matriz mutable
     * @param codigoMfa código TOTP de seis dígitos
     * @param llaveAes llave AES-256 del canal, disponible para el extremo que
     *                 descifrará las credenciales
     * @return mensaje INICIAR_SESION con el paquete cifrado en Base64
     * @throws ExcepcionCifrado si AES-GCM no puede cifrar
     * @throws CharacterCodingException si una matriz no se puede codificar como UTF-8
     */
    public Mensaje crear(
            String usuario,
            char[] contrasena,
            char[] codigoMfa,
            byte[] llaveAes
    ) throws ExcepcionCifrado, CharacterCodingException {

        Objects.requireNonNull(usuario, "El usuario es obligatorio");
        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");
        Objects.requireNonNull(codigoMfa, "El código MFA es obligatorio");
        Objects.requireNonNull(llaveAes, "La llave AES es obligatoria");

        byte[] usuarioBytes = null;
        byte[] contrasenaBytes = null;
        byte[] codigoMfaBytes = null;
        byte[] datosEnClaro = null;
        byte[] datosCifrados = null;

        try {
            if (usuario.trim().isEmpty()) {
                throw new IllegalArgumentException("El usuario no puede estar vacío");
            }
            validarCodigoMfa(codigoMfa);

            usuarioBytes = usuario.getBytes(StandardCharsets.UTF_8);
            contrasenaBytes = codificar(contrasena);
            codigoMfaBytes = codificar(codigoMfa);

            boolean longitudesInvalidas = usuarioBytes.length > MAX_USUARIO_BYTES
                    || contrasenaBytes.length == 0
                    || contrasenaBytes.length > MAX_CONTRASENA_BYTES;
            if (longitudesInvalidas) {
                throw new IllegalArgumentException(
                        "La longitud de las credenciales no es válida");
            }

            int tamano = 3 * Integer.BYTES
                    + usuarioBytes.length
                    + contrasenaBytes.length
                    + codigoMfaBytes.length;

            ByteBuffer paquete = ByteBuffer.allocate(tamano);
            paquete.putInt(usuarioBytes.length);
            paquete.put(usuarioBytes);
            paquete.putInt(contrasenaBytes.length);
            paquete.put(contrasenaBytes);
            paquete.putInt(codigoMfaBytes.length);
            paquete.put(codigoMfaBytes);
            datosEnClaro = paquete.array();

            datosCifrados = cifrador.cifrar(llaveAes, datosEnClaro);
            String valorBase64 =
                    Base64.getEncoder().encodeToString(datosCifrados);

            return new Mensaje(
                    TipoMensaje.INICIAR_SESION,
                    Collections.singletonMap(
                            CAMPO_CREDENCIALES_CIFRADAS,
                            valorBase64));

        } finally {
            Arrays.fill(contrasena, (char) 0);
            Arrays.fill(codigoMfa, (char) 0);
            limpiar(usuarioBytes);
            limpiar(contrasenaBytes);
            limpiar(codigoMfaBytes);
            limpiar(datosEnClaro);
            limpiar(datosCifrados);
        }
    }

    private static void validarCodigoMfa(char[] codigoMfa) {
        if (codigoMfa.length != DIGITOS_MFA) {
            throw new IllegalArgumentException(
                    "El código MFA debe tener seis dígitos");
        }
        for (char digito : codigoMfa) {
            if (digito < '0' || digito > '9') {
                throw new IllegalArgumentException(
                        "El código MFA solo admite dígitos");
            }
        }
    }

    private static byte[] codificar(char[] caracteres)
            throws CharacterCodingException {

        ByteBuffer buffer = StandardCharsets.UTF_8
                .newEncoder()
                .encode(CharBuffer.wrap(caracteres));

        byte[] resultado = new byte[buffer.remaining()];
        buffer.get(resultado);

        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }

        return resultado;
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
