package securevault.comun.protocolo;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Objects;

import securevault.comun.cifrado.CifradorHibrido;
import securevault.comun.cifrado.ExcepcionCifrado;

/**
 * Construye una petición de inicio de sesión sin colocar la contraseña ni
 * los datos sensibles como texto claro en los campos de {@link Mensaje}.
 *
 * El formato cifrado es:
 * [longitud usuario][usuario UTF-8]
 * [longitud contraseña][contraseña UTF-8]
 *
 * El extremo que descifra debe usar exactamente este formato y limpiar las
 * la matriz de contraseña después de verificarla.
 */
public final class SolicitudLoginSegura {

    private static final int MAX_USUARIO_BYTES = 128;
    private static final int MAX_CONTRASENA_BYTES = 1024;

    private final CifradorHibrido cifrador;

    /**
     * Crea la fábrica de solicitudes con cifrado híbrido.
     */
    public SolicitudLoginSegura() {
        this.cifrador = new CifradorHibrido();
    }

    /**
     * Construye el mensaje de inicio de sesión.
     *
     * Este método consume y limpia la matriz de contraseña recibida.
     * La llave pública del servidor no es secreta y no se limpia aquí.
     *
     * @param usuario identificador de la cuenta
     * @param contrasena contraseña en una matriz mutable
     * @param llavePublicaServidor llave pública RSA confiable del servidor
     * @return mensaje INICIAR_SESION con el paquete cifrado en Base64
     * @throws ExcepcionCifrado si el cifrado híbrido falla
     * @throws CharacterCodingException si una matriz no se puede codificar como UTF-8
     */
    public Mensaje crear(
            String usuario,
            char[] contrasena,
            PublicKey llavePublicaServidor
    ) throws ExcepcionCifrado, CharacterCodingException {

        Objects.requireNonNull(usuario, "El usuario es obligatorio");
        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");
        Objects.requireNonNull(
                llavePublicaServidor,
                "La llave pública del servidor es obligatoria");

        byte[] usuarioBytes = null;
        byte[] contrasenaBytes = null;
        byte[] datosEnClaro = null;
        byte[] datosCifrados = null;

        try {
            if (usuario.trim().isEmpty()) {
                throw new IllegalArgumentException("El usuario no puede estar vacío");
            }
            usuarioBytes = usuario.getBytes(StandardCharsets.UTF_8);
            contrasenaBytes = codificar(contrasena);

            boolean longitudesInvalidas = usuarioBytes.length > MAX_USUARIO_BYTES
                    || contrasenaBytes.length == 0
                    || contrasenaBytes.length > MAX_CONTRASENA_BYTES;
            if (longitudesInvalidas) {
                throw new IllegalArgumentException(
                        "La longitud de las credenciales no es válida");
            }

            int tamano = 2 * Integer.BYTES
                    + usuarioBytes.length
                    + contrasenaBytes.length;

            ByteBuffer paquete = ByteBuffer.allocate(tamano);
            paquete.putInt(usuarioBytes.length);
            paquete.put(usuarioBytes);
            paquete.putInt(contrasenaBytes.length);
            paquete.put(contrasenaBytes);
            datosEnClaro = paquete.array();

            datosCifrados = cifrador.cifrar(
                    llavePublicaServidor,
                    CifradorHibrido.TIPO_LOGIN,
                    datosEnClaro);
            String valorBase64 =
                    Base64.getEncoder().encodeToString(datosCifrados);

            return new Mensaje(
                    TipoMensaje.INICIAR_SESION,
                    Collections.singletonMap(
                            Mensaje.CAMPO_CREDENCIALES_CIFRADAS,
                            valorBase64));

        } finally {
            Arrays.fill(contrasena, (char) 0);
            limpiar(usuarioBytes);
            limpiar(contrasenaBytes);
            limpiar(datosEnClaro);
            limpiar(datosCifrados);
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
