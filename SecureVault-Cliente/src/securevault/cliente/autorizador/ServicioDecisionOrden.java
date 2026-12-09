package securevault.cliente.autorizador;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.AlmacenLlavesUsuario;
import securevault.cliente.seguridad.FirmadorDecisionOrden;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.SolicitudVerificacionMfaSegura;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class ServicioDecisionOrden {

    private static final long VIGENCIA_MAXIMA_MFA_MS = 3 * 60 * 1000L;
    private static final Set<String> CAMPOS_DESAFIO = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(Mensaje.CAMPO_DESAFIO_MFA_ID, Mensaje.CAMPO_EXPIRA_EN_MS, CamposOrden.CAMPO_ORDEN_ID)));
    private static final Set<String> CAMPOS_RESULTADO = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(CamposOrden.CAMPO_ORDEN_ID, CamposOrden.CAMPO_ESTADO)));

    private final ConexionServidor conexion;
    private final PublicKey llavePublicaServidor;

    public ServicioDecisionOrden(ConexionServidor conexion, PublicKey llavePublicaServidor) {
        this.conexion = Objects.requireNonNull(conexion, "La conexión es obligatoria.");
        if (!(llavePublicaServidor instanceof RSAPublicKey)) {
            throw new IllegalArgumentException("Se requiere la llave pública RSA confiable del servidor.");
        }
        RSAPublicKey rsa = (RSAPublicKey) llavePublicaServidor;
        if (rsa.getModulus().bitLength() < 2048 || rsa.getModulus().bitLength() > 4096
                || !rsa.getModulus().testBit(0) || !rsa.getPublicExponent().testBit(0)
                || rsa.getPublicExponent().bitLength() < 2
                || rsa.getPublicExponent().compareTo(rsa.getModulus()) >= 0) {
            throw new IllegalArgumentException("La llave pública RSA del servidor no es válida.");
        }
        this.llavePublicaServidor = llavePublicaServidor;
    }

    public DecisionPendiente solicitarCodigo(SesionUsuario sesion, DetalleOrden detalle,
            DecisionOrden decision, Path archivoFirma, char[] contrasenaArchivo)
            throws IOException, GeneralSecurityException {
        byte[] firma = null;
        try {
            validarSesion(sesion);
            Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
            Objects.requireNonNull(decision, "La decisión es obligatoria.");
            Objects.requireNonNull(archivoFirma, "El archivo de firma es obligatorio.");
            if (detalle.getResumen().getEstado() != EstadoOrden.PENDIENTE) {
                throw new IllegalStateException("La orden ya no está pendiente.");
            }
            if (detalle.getResumen().getSolicitanteId().getIdentificadorUsuario()
                    == sesion.getUsuarioId().getIdentificadorUsuario()) {
                throw new IllegalArgumentException("El solicitante no puede decidir sobre su propia orden.");
            }
            KeyPair llaves = new AlmacenLlavesUsuario().cargar(archivoFirma, contrasenaArchivo);
            firma = new FirmadorDecisionOrden().firmar(detalle, sesion.getUsuarioId(), decision, llaves.getPrivate());
            Folio folio = detalle.getResumen().getFolio();
            Map<String, String> campos = crearCampos(sesion, folio, decision, firma);
            validarSesion(sesion);
            final Mensaje respuesta;
            try {
                respuesta = conexion.enviar(new Mensaje(TipoMensaje.SOLICITAR_MFA_DECISION, campos));
            } catch (RuntimeException excepcion) {
                throw new IOException("No se pudo solicitar el código de la decisión.", excepcion);
            }
            if (respuesta != null && respuesta.esError()) {
                throw new ExcepcionDecisionOrden(leerError(respuesta));
            }
            if (respuesta == null || respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA
                    || !respuesta.getCampos().keySet().equals(CAMPOS_DESAFIO)
                    || !folio.toString().equals(respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID))) {
                throw new IOException("La respuesta al solicitar el código no es válida.");
            }
            String desafio = respuesta.getCampo(Mensaje.CAMPO_DESAFIO_MFA_ID);
            if (!desafio.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
                throw new IOException("El identificador del desafío no es válido.");
            }
            long expiraEnMs = leerVencimiento(respuesta.getCampo(Mensaje.CAMPO_EXPIRA_EN_MS));
            long ahora = System.currentTimeMillis();
            if (expiraEnMs <= ahora || expiraEnMs > sesion.getFechaExpiracionEpochMs()
                    || expiraEnMs - ahora > VIGENCIA_MAXIMA_MFA_MS) {
                throw new IOException("El vencimiento del desafío no es válido o ya pasó.");
            }
            validarSesion(sesion);
            return new DecisionPendiente(this, sesion, folio, decision, firma, desafio, expiraEnMs);
        } finally {
            if (contrasenaArchivo != null) {
                Arrays.fill(contrasenaArchivo, '\0');
            }
            if (firma != null) {
                Arrays.fill(firma, (byte) 0);
            }
        }
    }

    public EstadoOrden confirmar(SesionUsuario sesion, DecisionPendiente pendiente, char[] codigoMfa)
            throws IOException, GeneralSecurityException {
        try {
            Objects.requireNonNull(pendiente, "La decisión pendiente es obligatoria.");
            Mensaje peticion = iniciarConfirmacion(sesion, pendiente, codigoMfa);
            final Mensaje respuesta;
            try {
                respuesta = conexion.enviar(peticion);
            } catch (IOException | RuntimeException excepcion) {
                pendiente.terminar(EstadoSolicitud.NO_CONFIRMADA);
                throw new ExcepcionDecisionNoConfirmada(excepcion);
            }
            try {
                if (respuesta != null && respuesta.esError()) {
                    CodigoError error = leerError(respuesta);
                    if (error == CodigoError.ERROR_INTERNO) {
                        throw new IOException("El servidor no confirmó el resultado de la decisión.");
                    }
                    pendiente.terminar(error == CodigoError.AUTENTICACION_INVALIDA
                            ? EstadoSolicitud.ESPERANDO_CODIGO : EstadoSolicitud.INVALIDADA);
                    throw new ExcepcionDecisionOrden(error);
                }
                if (respuesta == null || respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA
                        || !respuesta.getCampos().keySet().equals(CAMPOS_RESULTADO)
                        || !pendiente.folio.toString().equals(respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID))
                        || !pendiente.decision.getEstadoFinal().name().equals(respuesta.getCampo(CamposOrden.CAMPO_ESTADO))) {
                    throw new IOException("La respuesta no confirma la decisión enviada.");
                }
                pendiente.terminar(EstadoSolicitud.CONFIRMADA);
                return pendiente.decision.getEstadoFinal();
            } catch (ExcepcionDecisionOrden excepcion) {
                throw excepcion;
            } catch (IOException | RuntimeException excepcion) {
                pendiente.terminar(EstadoSolicitud.NO_CONFIRMADA);
                throw new ExcepcionDecisionNoConfirmada(excepcion);
            }
        } finally {
            if (codigoMfa != null) {
                Arrays.fill(codigoMfa, '\0');
            }
        }
    }

    private Mensaje iniciarConfirmacion(SesionUsuario sesion, DecisionPendiente pendiente, char[] codigo)
            throws IOException, GeneralSecurityException {
        synchronized (pendiente) {
            validarSesion(sesion);
            if (pendiente.propietario != this
                    || pendiente.usuarioId != sesion.getUsuarioId().getIdentificadorUsuario()
                    || !pendiente.tokenSesion.equals(sesion.getTokenSesion())) {
                throw new IllegalArgumentException("La decisión pertenece a otra sesión o servicio.");
            }
            if (pendiente.estado != EstadoSolicitud.ESPERANDO_CODIGO) {
                throw new IllegalStateException("La decisión no admite otra confirmación.");
            }
            if (pendiente.haExpirado()) {
                pendiente.terminar(EstadoSolicitud.VENCIDA);
                throw new IllegalStateException("El código de la decisión venció. Solicita uno nuevo.");
            }
            final Mensaje mfa;
            try {
                mfa = new SolicitudVerificacionMfaSegura().crear(pendiente.desafioId, codigo, llavePublicaServidor);
            } catch (ExcepcionCifrado excepcion) {
                throw new GeneralSecurityException("No se pudo cifrar el código de la decisión.", excepcion);
            }
            Map<String, String> campos = crearCampos(sesion, pendiente.folio, pendiente.decision, pendiente.firma);
            campos.put(Mensaje.CAMPO_DESAFIO_MFA_ID, pendiente.desafioId);
            campos.put(Mensaje.CAMPO_CODIGO_MFA_CIFRADO, mfa.getCampo(Mensaje.CAMPO_CODIGO_MFA_CIFRADO));
            validarSesion(sesion);
            if (pendiente.haExpirado()) {
                pendiente.terminar(EstadoSolicitud.VENCIDA);
                throw new IllegalStateException("El código de la decisión venció. Solicita uno nuevo.");
            }
            Mensaje peticion = new Mensaje(pendiente.decision.getEstadoFinal() == EstadoOrden.AUTORIZADA
                    ? TipoMensaje.AUTORIZAR_ORDEN : TipoMensaje.RECHAZAR_ORDEN, campos);
            pendiente.estado = EstadoSolicitud.ENVIANDO;
            return peticion;
        }
    }

    private static Map<String, String> crearCampos(SesionUsuario sesion, Folio folio,
            DecisionOrden decision, byte[] firma) {
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(Mensaje.CAMPO_TOKEN, sesion.getTokenSesion());
        campos.put(CamposOrden.CAMPO_ORDEN_ID, folio.toString());
        campos.put(CamposOrden.CAMPO_ESTADO, decision.getEstadoFinal().name());
        campos.put(CamposOrden.CAMPO_MOTIVO_DECISION, decision.getMotivoDecision());
        campos.put(CamposOrden.CAMPO_FIRMA_AUTORIZADOR, Base64.getEncoder().encodeToString(firma));
        return campos;
    }

    private static void validarSesion(SesionUsuario sesion) {
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        if (!"AUTORIZADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("Se requiere una sesión de autorizador.");
        }
        if (sesion.haExpirado()) {
            throw new IllegalStateException("La sesión venció. Inicia sesión de nuevo.");
        }
    }

    private static CodigoError leerError(Mensaje respuesta) throws IOException {
        if (!respuesta.getCampos().keySet().equals(Collections.singleton(Mensaje.CAMPO_CODIGO_ERROR))) {
            throw new IOException("Los campos de la respuesta de error no son válidos.");
        }
        try {
            return CodigoError.valueOf(respuesta.getCampo(Mensaje.CAMPO_CODIGO_ERROR));
        } catch (IllegalArgumentException excepcion) {
            throw new IOException("El código de error del servidor no es válido.", excepcion);
        }
    }

    private static long leerVencimiento(String texto) throws IOException {
        if (!texto.matches("[1-9][0-9]{0,18}")) {
            throw new IOException("El vencimiento del desafío no es válido.");
        }
        try {
            return Long.parseLong(texto);
        } catch (NumberFormatException excepcion) {
            throw new IOException("El vencimiento del desafío está fuera del intervalo permitido.", excepcion);
        }
    }

    public enum EstadoSolicitud {
        ESPERANDO_CODIGO, ENVIANDO, CONFIRMADA, INVALIDADA, NO_CONFIRMADA, VENCIDA, CANCELADA
    }

    public static final class DecisionPendiente implements AutoCloseable {

        private final ServicioDecisionOrden propietario;
        private final long usuarioId;
        private final String tokenSesion;
        private final Folio folio;
        private final DecisionOrden decision;
        private final byte[] firma;
        private final String desafioId;
        private final long expiraEnMs;
        private EstadoSolicitud estado = EstadoSolicitud.ESPERANDO_CODIGO;

        private DecisionPendiente(ServicioDecisionOrden propietario, SesionUsuario sesion,
                Folio folio, DecisionOrden decision, byte[] firma, String desafioId, long expiraEnMs) {
            this.propietario = propietario;
            this.usuarioId = sesion.getUsuarioId().getIdentificadorUsuario();
            this.tokenSesion = sesion.getTokenSesion();
            this.folio = folio;
            this.decision = decision;
            this.firma = firma.clone();
            this.desafioId = desafioId;
            this.expiraEnMs = expiraEnMs;
        }

        public Folio getFolio() {
            return folio;
        }

        public DecisionOrden getDecision() {
            return decision;
        }

        public long getExpiraEnMs() {
            return expiraEnMs;
        }

        public boolean haExpirado() {
            return System.currentTimeMillis() >= expiraEnMs;
        }

        public synchronized EstadoSolicitud getEstadoSolicitud() {
            return estado;
        }

        private synchronized void terminar(EstadoSolicitud nuevoEstado) {
            estado = nuevoEstado;
            if (nuevoEstado != EstadoSolicitud.ESPERANDO_CODIGO) {
                Arrays.fill(firma, (byte) 0);
            }
        }

        @Override
        public synchronized void close() {
            if (estado == EstadoSolicitud.ENVIANDO) {
                throw new IllegalStateException("Espera la respuesta de la decisión antes de cerrar.");
            }
            if (estado == EstadoSolicitud.ESPERANDO_CODIGO) {
                terminar(EstadoSolicitud.CANCELADA);
            } else {
                Arrays.fill(firma, (byte) 0);
            }
        }
    }
}
