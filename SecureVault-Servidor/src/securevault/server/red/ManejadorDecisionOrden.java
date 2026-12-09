package securevault.server.red;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableDecision;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.LlavePublicaRepository;
import securevault.server.datos.OrdenRepository;
import securevault.server.seguridad.DesafioMfaCorreo;
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioMfaDecision;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;
import securevault.server.seguridad.VerificadorDecisionOrden;

/**
 *
 * @author adair
 */
public final class ManejadorDecisionOrden implements ManejadorMensaje {

    private static final Logger REGISTRO = Logger.getLogger(ManejadorDecisionOrden.class.getName());
    private static final Set<String> CAMPOS_SOLICITUD = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(Mensaje.CAMPO_TOKEN, CamposOrden.CAMPO_ORDEN_ID, CamposOrden.CAMPO_ESTADO,
                    CamposOrden.CAMPO_MOTIVO_DECISION, CamposOrden.CAMPO_FIRMA_AUTORIZADOR)));
    private static final Set<String> CAMPOS_CONFIRMACION;

    static {
        Set<String> campos = new HashSet<>(CAMPOS_SOLICITUD);
        campos.add(Mensaje.CAMPO_DESAFIO_MFA_ID);
        campos.add(Mensaje.CAMPO_CODIGO_MFA_CIFRADO);
        CAMPOS_CONFIRMACION = Collections.unmodifiableSet(campos);
    }

    private final ServicioTokenHmac tokens;
    private final LlavePublicaRepository llavesPublicas;
    private final OrdenRepository ordenes;
    private final ServicioMfaDecision mfa;
    private final DescifradorAutenticacion descifrador;
    private final ServicioBitacora bitacora;

    public ManejadorDecisionOrden(ServicioTokenHmac tokens, LlavePublicaRepository llavesPublicas,
            OrdenRepository ordenes, ServicioMfaDecision mfa,
            DescifradorAutenticacion descifrador, ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens);
        this.llavesPublicas = Objects.requireNonNull(llavesPublicas);
        this.ordenes = Objects.requireNonNull(ordenes);
        this.mfa = Objects.requireNonNull(mfa);
        this.descifrador = Objects.requireNonNull(descifrador);
        this.bitacora = Objects.requireNonNull(bitacora);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        Long usuarioId = null;
        CodigoError error;
        try {
            Token sesion = validarSesion(peticion.getCampo(Mensaje.CAMPO_TOKEN), null);
            usuarioId = sesion.getUsuarioId();
            if (!"AUTORIZADOR".equals(sesion.getRolCodigo())) {
                throw new RechazoDecision(CodigoError.PERMISO_DENEGADO);
            }
            try (Solicitud solicitud = leerSolicitud(peticion)) {
                return peticion.getTipo() == TipoMensaje.SOLICITAR_MFA_DECISION
                        ? solicitarCodigo(peticion, sesion, solicitud)
                        : confirmarDecision(peticion, sesion, solicitud);
            }
        } catch (RechazoDecision excepcion) {
            error = excepcion.codigo;
        } catch (IllegalArgumentException excepcion) {
            error = CodigoError.MENSAJE_INVALIDO;
        } catch (ExcepcionCifrado excepcion) {
            error = CodigoError.INTEGRIDAD_ORDEN_INVALIDA;
        } catch (SQLException | GeneralSecurityException | IOException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo procesar la decisión de la orden.");
            error = CodigoError.ERROR_INTERNO;
        } catch (RuntimeException excepcion) {
            REGISTRO.log(Level.SEVERE, "Falló el procesamiento de la decisión de la orden.");
            error = CodigoError.ERROR_INTERNO;
        }
        if (!registrarRechazo(peticion.getTipo(), usuarioId, error)) {
            error = CodigoError.ERROR_INTERNO;
        }
        return Mensaje.crearError(error);
    }

    private Mensaje solicitarCodigo(Mensaje peticion, Token sesion, Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {
        Optional<DetalleOrden> encontrado;
        try {
            encontrado = ordenes.buscarDetallePendiente(new UsuarioId(sesion.getUsuarioId()), solicitud.folio);
        } catch (ExcepcionCifrado | GeneralSecurityException excepcion) {
            throw new RechazoDecision(CodigoError.INTEGRIDAD_ORDEN_INVALIDA);
        }
        if (!encontrado.isPresent()) {
            throw new RechazoDecision(CodigoError.ORDEN_NO_DISPONIBLE);
        }
        DetalleOrden detalle = encontrado.get();
        Optional<byte[]> publica = llavesPublicas.buscarPorUsuarioId(sesion.getUsuarioId());
        if (!publica.isPresent()) {
            throw new RechazoDecision(CodigoError.LLAVE_PUBLICA_NO_REGISTRADA);
        }
        byte[] publicaDer = publica.get();
        try {
            if (!new VerificadorDecisionOrden().verificarFirmas(detalle,
                    new UsuarioId(sesion.getUsuarioId()), solicitud.decision, publicaDer, solicitud.firma)) {
                throw new RechazoDecision(CodigoError.FIRMA_INVALIDA);
            }
        } catch (GeneralSecurityException excepcion) {
            throw new RechazoDecision(CodigoError.FIRMA_INVALIDA);
        } finally {
            Arrays.fill(publicaDer, (byte) 0);
        }
        Token vigente = validarSesion(peticion.getCampo(Mensaje.CAMPO_TOKEN), sesion);
        byte[] huella = ContenidoFirmableDecision.calcularHuellaDecision(
                detalle, new UsuarioId(vigente.getUsuarioId()), solicitud.decision);
        DesafioMfaCorreo desafio;
        try {
            desafio = mfa.enviarCodigo(vigente, huella, System.currentTimeMillis());
        } finally {
            Arrays.fill(huella, (byte) 0);
        }
        boolean confirmado = false;
        try {
            bitacora.registrarEvento(vigente.getUsuarioId(), TipoMensaje.SOLICITAR_MFA_DECISION.name(),
                    "EXITOSO", "Código solicitado. Folio: " + solicitud.folio + ". Decisión: "
                            + solicitud.decision.getEstadoFinal().name() + ".", System.currentTimeMillis());
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(Mensaje.CAMPO_DESAFIO_MFA_ID, desafio.getDesafioMfaId());
            campos.put(Mensaje.CAMPO_EXPIRA_EN_MS, Long.toString(desafio.getExpiraEnMs()));
            campos.put(CamposOrden.CAMPO_ORDEN_ID, solicitud.folio.toString());
            Mensaje respuesta = new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
            confirmado = true;
            return respuesta;
        } finally {
            if (!confirmado) {
                mfa.cancelarDesafio(desafio.getDesafioMfaId());
            }
        }
    }

    private Mensaje confirmarDecision(Mensaje peticion, Token sesion, Solicitud solicitud)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {
        final boolean registrada;
        try {
            registrada = ordenes.registrarDecisionPendiente(new UsuarioId(sesion.getUsuarioId()),
                    solicitud.folio, solicitud.decision, solicitud.firma, bitacora, detalle -> {
                        Token vigente = validarSesion(peticion.getCampo(Mensaje.CAMPO_TOKEN), sesion);
                        char[] codigo = null;
                        byte[] huella = null;
                        try {
                            codigo = descifrador.descifrarCodigoMfa(solicitud.codigoCifrado);
                            huella = ContenidoFirmableDecision.calcularHuellaDecision(
                                    detalle, new UsuarioId(vigente.getUsuarioId()), solicitud.decision);
                            if (!mfa.verificarCodigo(solicitud.desafioId, vigente, huella,
                                    codigo, System.currentTimeMillis())) {
                                throw new RechazoDecision(CodigoError.AUTENTICACION_INVALIDA);
                            }
                        } catch (ExcepcionCifrado excepcion) {
                            throw new RechazoDecision(CodigoError.AUTENTICACION_INVALIDA);
                        } finally {
                            if (codigo != null) {
                                Arrays.fill(codigo, '\0');
                            }
                            if (huella != null) {
                                Arrays.fill(huella, (byte) 0);
                            }
                        }
                    });
        } catch (RechazoDecision excepcion) {
            throw excepcion;
        } catch (GeneralSecurityException excepcion) {
            throw new RechazoDecision(CodigoError.FIRMA_INVALIDA);
        }
        if (!registrada) {
            throw new RechazoDecision(CodigoError.ORDEN_NO_DISPONIBLE);
        }
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CamposOrden.CAMPO_ORDEN_ID, solicitud.folio.toString());
        campos.put(CamposOrden.CAMPO_ESTADO, solicitud.decision.getEstadoFinal().name());
        return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
    }

    private Token validarSesion(String texto, Token anterior)
            throws SQLException, GeneralSecurityException {
        Optional<Token> vigente = tokens.validar(texto, System.currentTimeMillis());
        if (!vigente.isPresent() || (anterior != null
                && (vigente.get().getUsuarioId() != anterior.getUsuarioId()
                || !vigente.get().getJti().equals(anterior.getJti())))) {
            throw new RechazoDecision(CodigoError.TOKEN_INVALIDO);
        }
        return vigente.get();
    }

    private static Solicitud leerSolicitud(Mensaje peticion) {
        boolean pedirCodigo = peticion.getTipo() == TipoMensaje.SOLICITAR_MFA_DECISION;
        if ((!pedirCodigo && peticion.getTipo() != TipoMensaje.AUTORIZAR_ORDEN
                && peticion.getTipo() != TipoMensaje.RECHAZAR_ORDEN)
                || !peticion.getCampos().keySet().equals(pedirCodigo ? CAMPOS_SOLICITUD : CAMPOS_CONFIRMACION)) {
            throw new IllegalArgumentException("El mensaje de decisión no es válido.");
        }
        String folio = peticion.getCampo(CamposOrden.CAMPO_ORDEN_ID);
        if (!folio.matches("[1-9][0-9]{0,18}")) {
            throw new IllegalArgumentException("El folio no es válido.");
        }
        DecisionOrden decision = new DecisionOrden(
                EstadoOrden.valueOf(peticion.getCampo(CamposOrden.CAMPO_ESTADO)),
                peticion.getCampo(CamposOrden.CAMPO_MOTIVO_DECISION));
        if ((!pedirCodigo && peticion.getTipo() == TipoMensaje.AUTORIZAR_ORDEN
                && decision.getEstadoFinal() != EstadoOrden.AUTORIZADA)
                || (!pedirCodigo && peticion.getTipo() == TipoMensaje.RECHAZAR_ORDEN
                && decision.getEstadoFinal() != EstadoOrden.RECHAZADA)) {
            throw new IllegalArgumentException("El estado no corresponde al mensaje.");
        }
        Folio numero = new Folio(Long.parseLong(folio));
        String firma = peticion.getCampo(CamposOrden.CAMPO_FIRMA_AUTORIZADOR);
        if (firma.isEmpty() || firma.length() > 684) {
            throw new IllegalArgumentException("El tamaño de la firma no es válido.");
        }
        String desafio = null;
        String codigoCifrado = null;
        if (!pedirCodigo) {
            desafio = peticion.getCampo(Mensaje.CAMPO_DESAFIO_MFA_ID);
            codigoCifrado = peticion.getCampo(Mensaje.CAMPO_CODIGO_MFA_CIFRADO);
            if (!desafio.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                    || codigoCifrado.isEmpty() || codigoCifrado.length() > 736) {
                throw new IllegalArgumentException("Los campos MFA no son válidos.");
            }
        }
        byte[] firmaBytes = Base64.getDecoder().decode(firma);
        if (firmaBytes.length < 256 || firmaBytes.length > 512) {
            Arrays.fill(firmaBytes, (byte) 0);
            throw new IllegalArgumentException("El tamaño de la firma no es válido.");
        }
        return new Solicitud(numero, decision, firmaBytes, desafio, codigoCifrado);
    }

    private boolean registrarRechazo(TipoMensaje tipo, Long usuarioId, CodigoError error) {
        try {
            bitacora.registrarEvento(usuarioId, tipo.name(),
                    error == CodigoError.ERROR_INTERNO ? "ERROR" : "RECHAZADO",
                    "Decisión no confirmada: " + error.name() + ".", System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo registrar el rechazo de la decisión.");
            return false;
        }
    }

    private static final class Solicitud implements AutoCloseable {
        private final Folio folio;
        private final DecisionOrden decision;
        private final byte[] firma;
        private final String desafioId;
        private final String codigoCifrado;

        private Solicitud(Folio folio, DecisionOrden decision, byte[] firma,
                String desafioId, String codigoCifrado) {
            this.folio = folio;
            this.decision = decision;
            this.firma = firma;
            this.desafioId = desafioId;
            this.codigoCifrado = codigoCifrado;
        }

        @Override
        public void close() {
            Arrays.fill(firma, (byte) 0);
        }
    }

    private static final class RechazoDecision extends GeneralSecurityException {
        private final CodigoError codigo;

        private RechazoDecision(CodigoError codigo) {
            super(codigo.name());
            this.codigo = codigo;
        }
    }
}
