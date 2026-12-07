package securevault.comun.protocolo;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Mensaje inmutable del protocolo: un {@link TipoMensaje} y campos de texto
 * con nombre. Los datos binarios, como firmas o llaves, viajan en Base64.
 */
public final class Mensaje {

    /** Campo de las respuestas de error con el nombre del {@link CodigoError}. */
    public static final String CAMPO_CODIGO_ERROR = "codigoError";

    /** Campo con el token de acceso de cada petición después del inicio de sesión. */
    public static final String CAMPO_TOKEN = "token";

    /** Campo cifrado con usuario y contraseña en INICIAR_SESION. */
    public static final String CAMPO_CREDENCIALES_CIFRADAS =
            "credencialesCifradas";

    /** Campo con el identificador del desafío MFA enviado al cliente. */
    public static final String CAMPO_DESAFIO_MFA_ID = "desafioMfaId";

    /** Campo cifrado con el código MFA enviado por el cliente. */
    public static final String CAMPO_CODIGO_MFA_CIFRADO =
            "codigoMfaCifrado";

    /** Campo de respuesta con la hora de expiración en milisegundos. */
    public static final String CAMPO_EXPIRA_EN_MS = "expiraEnMs";

    /** Campo de respuesta con el identificador del usuario autenticado. */
    public static final String CAMPO_USUARIO_ID = "usuarioId";

    /** Campo de respuesta con el nombre de usuario autenticado. */
    public static final String CAMPO_NOMBRE_USUARIO = "nombreUsuario";

    /** Campo de respuesta con el código del rol autenticado. */
    public static final String CAMPO_ROL_CODIGO = "rolCodigo";

    /** Campo interno que solo se crea después de descifrar el login en servidor. */
    public static final String CAMPO_CONTRASENA = "contrasena";

    /** Campo interno que solo se crea después de descifrar el MFA en servidor. */
    public static final String CAMPO_CODIGO_MFA = "codigoMfa";

    private static final String MENSAJE_TIPO_NULO = "El tipo del mensaje es obligatorio";
    private static final String MENSAJE_CAMPOS_NULOS = "Los campos del mensaje son obligatorios";
    private static final String MENSAJE_CAMPO_NULO = "Los campos no admiten nombres ni valores nulos";
    private static final String MENSAJE_CODIGO_NULO = "El código de error es obligatorio";
    private static final String MENSAJE_NO_ES_ERROR = "El mensaje no es una respuesta de error";

    private final TipoMensaje tipo;
    private final Map<String, String> campos;

    /**
     * Crea un mensaje con una copia de los campos recibidos.
     *
     * @param tipo tipo del mensaje
     * @param campos campos del mensaje, sin nombres ni valores nulos
     */
    public Mensaje(TipoMensaje tipo, Map<String, String> campos) {
        this.tipo = Objects.requireNonNull(tipo, MENSAJE_TIPO_NULO);
        Objects.requireNonNull(campos, MENSAJE_CAMPOS_NULOS);
        boolean tieneNulos = campos.containsKey(null) || campos.containsValue(null);
        if (tieneNulos) {
            throw new IllegalArgumentException(MENSAJE_CAMPO_NULO);
        }
        this.campos = Collections.unmodifiableMap(new LinkedHashMap<>(campos));
    }

    /**
     * Devuelve el tipo del mensaje.
     *
     * @return tipo del mensaje
     */
    public TipoMensaje getTipo() {
        return tipo;
    }

    /**
     * Devuelve los campos del mensaje en el orden en que se agregaron.
     *
     * @return vista no modificable de los campos
     */
    public Map<String, String> getCampos() {
        return campos;
    }

    /**
     * Crea un mensaje sin campos.
     *
     * @param tipo tipo del mensaje
     * @return mensaje sin campos
     */
    public static Mensaje crearSinCampos(TipoMensaje tipo) {
        return new Mensaje(tipo, Collections.<String, String>emptyMap());
    }

    /**
     * Crea una respuesta de error con el código indicado.
     *
     * @param codigo código de error para el cliente
     * @return mensaje {@link TipoMensaje#RESPUESTA_ERROR}
     */
    public static Mensaje crearError(CodigoError codigo) {
        Objects.requireNonNull(codigo, MENSAJE_CODIGO_NULO);
        return new Mensaje(TipoMensaje.RESPUESTA_ERROR,
                Collections.singletonMap(CAMPO_CODIGO_ERROR, codigo.name()));
    }

    /**
     * Devuelve el valor de un campo.
     *
     * @param nombre nombre del campo
     * @return valor del campo o {@code null} si el mensaje no lo tiene
     */
    public String getCampo(String nombre) {
        return campos.get(nombre);
    }

    /**
     * Indica si el mensaje tiene el campo indicado.
     *
     * @param nombre nombre del campo
     * @return {@code true} si el campo existe
     */
    public boolean tieneCampo(String nombre) {
        return campos.containsKey(nombre);
    }

    /**
     * Indica si el mensaje es una respuesta de error.
     *
     * @return {@code true} si el tipo es {@link TipoMensaje#RESPUESTA_ERROR}
     */
    public boolean esError() {
        return tipo == TipoMensaje.RESPUESTA_ERROR;
    }

    /**
     * Devuelve el código de una respuesta de error.
     *
     * @return código de error del mensaje
     * @throws IllegalStateException si el mensaje no es una respuesta de error
     */
    public CodigoError getCodigoError() {
        if (!esError()) {
            throw new IllegalStateException(MENSAJE_NO_ES_ERROR);
        }
        return CodigoError.valueOf(campos.get(CAMPO_CODIGO_ERROR));
    }
}
