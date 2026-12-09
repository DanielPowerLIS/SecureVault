package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.OrdenRepository;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

/**
 *
 * @author adair
 */
public final class ManejadorConsultarOrdenes implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorConsultarOrdenes.class.getName());
    private static final Set<String> CAMPOS_PERMITIDOS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(Mensaje.CAMPO_TOKEN,
                    CamposOrden.CAMPO_FOLIO_POSTERIOR, CamposOrden.CAMPO_LIMITE)));

    private final ServicioTokenHmac tokens;
    private final OrdenRepository ordenes;
    private final ServicioBitacora bitacora;
    private final TipoMensaje tipoConsulta;
    private final String rolPermitido;

    public ManejadorConsultarOrdenes(
            ServicioTokenHmac tokens,
            OrdenRepository ordenes,
            ServicioBitacora bitacora,
            TipoMensaje tipoConsulta) {

        this.tokens = Objects.requireNonNull(tokens);
        this.ordenes = Objects.requireNonNull(ordenes);
        this.bitacora = Objects.requireNonNull(bitacora);
        this.tipoConsulta = Objects.requireNonNull(tipoConsulta);

        if (tipoConsulta == TipoMensaje.CONSULTAR_ORDENES_PROPIAS) {
            rolPermitido = "OPERADOR";
        } else if (tipoConsulta == TipoMensaje.CONSULTAR_ORDENES_PENDIENTES) {
            rolPermitido = "AUTORIZADOR";
        } else {
            throw new IllegalArgumentException("El tipo de consulta de órdenes no es válido.");
        }
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        Long usuarioId = null;
        Mensaje respuesta;

        try {
            Optional<Token> sesion = tokens.validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN), System.currentTimeMillis());
            if (!sesion.isPresent()) {
                respuesta = Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            } else {
                Token token = sesion.get();
                usuarioId = token.getUsuarioId();
                respuesta = consultar(peticion, token);
            }
        } catch (IllegalArgumentException excepcion) {
            respuesta = Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        } catch (SQLException | GeneralSecurityException | ExcepcionCifrado excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudieron consultar las órdenes.", excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        if (!registrarEvento(usuarioId, respuesta)) {
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }

    private Mensaje consultar(Mensaje peticion, Token token)
            throws SQLException, ExcepcionCifrado {

        if (!rolPermitido.equals(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }
        if (peticion.getTipo() != tipoConsulta
                || !peticion.tieneCampo(Mensaje.CAMPO_TOKEN)
                || !CAMPOS_PERMITIDOS.containsAll(peticion.getCampos().keySet())) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        long folioPosterior = leerFolioPosterior(
                peticion.getCampo(CamposOrden.CAMPO_FOLIO_POSTERIOR));
        int limite = leerLimite(peticion.getCampo(CamposOrden.CAMPO_LIMITE));
        UsuarioId usuarioId = new UsuarioId(token.getUsuarioId());

        List<ResumenOrden> resumenes = tipoConsulta == TipoMensaje.CONSULTAR_ORDENES_PROPIAS
                ? ordenes.consultarPropias(usuarioId, folioPosterior, limite)
                : ordenes.consultarPendientes(usuarioId, folioPosterior, limite);

        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CamposOrden.CAMPO_CANTIDAD, Integer.toString(resumenes.size()));
        long siguienteFolio = resumenes.isEmpty() ? folioPosterior
                : resumenes.get(resumenes.size() - 1).getFolio().getNumeroFolio();
        campos.put(CamposOrden.CAMPO_SIGUIENTE_FOLIO, Long.toString(siguienteFolio));

        for (int indice = 0; indice < resumenes.size(); indice++) {
            ResumenOrden resumen = resumenes.get(indice);
            String prefijo = CamposOrden.prefijoOrden(indice);
            campos.put(prefijo + CamposOrden.CAMPO_ORDEN_ID, resumen.getFolio().toString());
            campos.put(prefijo + CamposOrden.CAMPO_SOLICITANTE_ID,
                    resumen.getSolicitanteId().toString());
            campos.put(prefijo + CamposOrden.CAMPO_MONTO, resumen.getMonto().toString());
            campos.put(prefijo + CamposOrden.CAMPO_BENEFICIARIO,
                    resumen.getBeneficiario().toString());
            campos.put(prefijo + CamposOrden.CAMPO_DESCRIPCION,
                    resumen.getDescripcion().toString());
            campos.put(prefijo + CamposOrden.CAMPO_ESTADO, resumen.getEstado().name());
            campos.put(prefijo + CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS,
                    Long.toString(resumen.getFechaCreacionEpochMs()));
        }

        return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
    }

    private static long leerFolioPosterior(String textoFolio) {
        if (textoFolio == null) {
            return 0;
        }
        if (!textoFolio.matches("[0-9]{1,19}")) {
            throw new IllegalArgumentException("El folio de paginación no es válido.");
        }
        return Long.parseLong(textoFolio);
    }

    private static int leerLimite(String textoLimite) {
        if (textoLimite == null) {
            return OrdenRepository.MAXIMO_ORDENES_POR_PAGINA;
        }
        if (!textoLimite.matches("[0-9]{1,2}")) {
            throw new IllegalArgumentException("El límite de la consulta no es válido.");
        }
        int limite = Integer.parseInt(textoLimite);
        if (limite < 1 || limite > OrdenRepository.MAXIMO_ORDENES_POR_PAGINA) {
            throw new IllegalArgumentException("La consulta admite entre 1 y 8 órdenes.");
        }
        return limite;
    }

    private boolean registrarEvento(Long usuarioId, Mensaje respuesta) {
        String resultado = "EXITOSO";
        String detalle = "Consulta de órdenes atendida.";
        if (respuesta.esError()) {
            resultado = respuesta.getCodigoError() == CodigoError.ERROR_INTERNO
                    ? "ERROR" : "RECHAZADO";
            detalle = "Consulta de órdenes: " + respuesta.getCodigoError().name();
        }

        try {
            bitacora.registrarEvento(usuarioId, tipoConsulta.name(), resultado,
                    detalle, System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar el evento de consulta de órdenes.", excepcion);
            return false;
        }
    }
}
