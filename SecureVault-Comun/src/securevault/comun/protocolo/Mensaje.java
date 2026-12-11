package securevault.comun.protocolo;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

public final class Mensaje {

    public static final String CAMPO_CODIGO_ERROR = "codigoError";

    public static final String CAMPO_TOKEN = "token";

    public static final String CAMPO_CREDENCIALES_CIFRADAS =
            "credencialesCifradas";

    public static final String CAMPO_DESAFIO_MFA_ID = "desafioMfaId";

    public static final String CAMPO_CODIGO_MFA_CIFRADO =
            "codigoMfaCifrado";

    public static final String CAMPO_EXPIRA_EN_MS = "expiraEnMs";

    public static final String CAMPO_USUARIO_ID = "usuarioId";

    public static final String CAMPO_NOMBRE_USUARIO = "nombreUsuario";

    public static final String CAMPO_ROL_CODIGO = "rolCodigo";

    public static final String CAMPO_CONTRASENA = "contrasena";

    public static final String CAMPO_CODIGO_MFA = "codigoMfa";

    private static final String MENSAJE_TIPO_NULO = "El tipo del mensaje es obligatorio";
    private static final String MENSAJE_CAMPOS_NULOS = "Los campos del mensaje son obligatorios";
    private static final String MENSAJE_CAMPO_NULO = "Los campos no admiten nombres ni valores nulos";
    private static final String MENSAJE_CODIGO_NULO = "El código de error es obligatorio";
    private static final String MENSAJE_NO_ES_ERROR = "El mensaje no es una respuesta de error";

    private final TipoMensaje tipo;
    private final Map<String, String> campos;

    public Mensaje(TipoMensaje tipo, Map<String, String> campos) {
        this.tipo = Objects.requireNonNull(tipo, MENSAJE_TIPO_NULO);
        Objects.requireNonNull(campos, MENSAJE_CAMPOS_NULOS);
        boolean tieneNulos = campos.containsKey(null) || campos.containsValue(null);
        if (tieneNulos) {
            throw new IllegalArgumentException(MENSAJE_CAMPO_NULO);
        }
        this.campos = Collections.unmodifiableMap(new LinkedHashMap<>(campos));
    }

    public TipoMensaje getTipo() {
        return tipo;
    }

    public Map<String, String> getCampos() {
        return campos;
    }

    public static Mensaje crearSinCampos(TipoMensaje tipo) {
        return new Mensaje(tipo, Collections.<String, String>emptyMap());
    }

    public static Mensaje crearError(CodigoError codigo) {
        Objects.requireNonNull(codigo, MENSAJE_CODIGO_NULO);
        return new Mensaje(TipoMensaje.RESPUESTA_ERROR,
                Collections.singletonMap(CAMPO_CODIGO_ERROR, codigo.name()));
    }

    public String getCampo(String nombre) {
        return campos.get(nombre);
    }

    public boolean tieneCampo(String nombre) {
        return campos.containsKey(nombre);
    }

    public boolean esError() {
        return tipo == TipoMensaje.RESPUESTA_ERROR;
    }

    public CodigoError getCodigoError() {
        if (!esError()) {
            throw new IllegalStateException(MENSAJE_NO_ES_ERROR);
        }
        return CodigoError.valueOf(campos.get(CAMPO_CODIGO_ERROR));
    }
}
