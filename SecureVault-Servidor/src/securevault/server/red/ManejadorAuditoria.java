/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.modelo.EventoBitacora;
import securevault.server.datos.repository.BitacoraRepository;
import securevault.server.datos.repository.UsuarioRepository;
import securevault.server.seguridad.ResultadoAuditoriaBitacora;
import securevault.server.seguridad.ServicioBitacora;

public final class ManejadorAuditoria implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorAuditoria.class.getName());
    private static final int EVENTOS_POR_PAGINA = 8;

    private final BitacoraRepository repositorio;
    private final ServicioBitacora bitacora;
    private final UsuarioRepository usuarios;

    public ManejadorAuditoria(
            BitacoraRepository repositorio, ServicioBitacora bitacora, UsuarioRepository usuarios) {
        this.repositorio = Objects.requireNonNull(repositorio);
        this.bitacora = Objects.requireNonNull(bitacora);
        this.usuarios = Objects.requireNonNull(usuarios);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        if (peticion.getTipo() != TipoMensaje.CONSULTAR_BITACORA
                && peticion.getTipo() != TipoMensaje.EJECUTAR_AUDITORIA) {
            return Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
        }
        try {
            long posterior = leerEventoPosterior(peticion);
            return peticion.getTipo() == TipoMensaje.CONSULTAR_BITACORA
                    ? consultarBitacora(posterior) : ejecutarAuditoria(posterior);
        } catch (IllegalArgumentException excepcion) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }
    }

    private Mensaje consultarBitacora(long posterior) {
        try {
            List<EventoBitacora> eventos = repositorio.listarEventosPosteriores(
                    posterior, EVENTOS_POR_PAGINA + 1);
            int cantidad = Math.min(eventos.size(), EVENTOS_POR_PAGINA);
            long ultimo = cantidad == 0 ? posterior : eventos.get(cantidad - 1).getEventoId();
            Map<String, String> campos = crearCabecera(
                    cantidad, eventos.size() > EVENTOS_POR_PAGINA, ultimo);
            Set<Long> usuarioIds = new HashSet<>();
            for (int indice = 0; indice < cantidad; indice++) {
                agregarUsuario(usuarioIds, eventos.get(indice).getUsuarioId());
            }
            Map<Long, String> nombres = usuarios.buscarNombresPorUsuarioIds(usuarioIds);
            for (int indice = 0; indice < cantidad; indice++) {
                EventoBitacora evento = eventos.get(indice);
                String prefijo = "evento." + indice + ".";
                campos.put(prefijo + "eventoId", Long.toString(evento.getEventoId()));
                campos.put(prefijo + "fechaEpochMs", Long.toString(evento.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId", evento.getUsuarioId() == null
                        ? "" : Long.toString(evento.getUsuarioId()));
                campos.put(prefijo + Mensaje.CAMPO_NOMBRE_USUARIO, nombreDe(nombres, evento.getUsuarioId()));
                campos.put(prefijo + "accion", evento.getAccion());
                campos.put(prefijo + "resultado", evento.getResultado());
                campos.put(prefijo + "detalle", evento.getDetalle());
            }
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo consultar la bitácora.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }

    private Mensaje ejecutarAuditoria(long posterior) {
        try {
            List<ResultadoAuditoriaBitacora> resultados = bitacora.verificarCadena();
            List<ResultadoAuditoriaBitacora> pagina = new ArrayList<>();
            int corrompidos = 0;
            for (ResultadoAuditoriaBitacora resultado : resultados) {
                if (!resultado.isVerificado()) {
                    corrompidos++;
                }
                if (resultado.getEventoId() > posterior
                        && pagina.size() <= EVENTOS_POR_PAGINA) {
                    pagina.add(resultado);
                }
            }
            int cantidad = Math.min(pagina.size(), EVENTOS_POR_PAGINA);
            long ultimo = cantidad == 0 ? posterior : pagina.get(cantidad - 1).getEventoId();
            Map<String, String> campos = crearCabecera(
                    cantidad, pagina.size() > EVENTOS_POR_PAGINA, ultimo);
            campos.put("totalAuditados", Integer.toString(resultados.size()));
            campos.put("totalCorrompidos", Integer.toString(corrompidos));
            Set<Long> usuarioIds = new HashSet<>();
            for (int indice = 0; indice < cantidad; indice++) {
                agregarUsuario(usuarioIds, pagina.get(indice).getUsuarioId());
            }
            Map<Long, String> nombres = usuarios.buscarNombresPorUsuarioIds(usuarioIds);
            for (int indice = 0; indice < cantidad; indice++) {
                ResultadoAuditoriaBitacora resultado = pagina.get(indice);
                String prefijo = "auditoria." + indice + ".";
                campos.put(prefijo + "eventoId", Long.toString(resultado.getEventoId()));
                campos.put(prefijo + "fechaEpochMs", Long.toString(resultado.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId", resultado.getUsuarioId() == null
                        ? "" : Long.toString(resultado.getUsuarioId()));
                campos.put(prefijo + Mensaje.CAMPO_NOMBRE_USUARIO, nombreDe(nombres, resultado.getUsuarioId()));
                campos.put(prefijo + "accion", resultado.getAccion());
                campos.put(prefijo + "estado", resultado.isVerificado()
                        ? "VERIFICADO" : "CORROMPIDO");
                campos.put(prefijo + "detalle", resultado.getDetalle());
            }
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo verificar la bitácora.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }

    private static void agregarUsuario(Set<Long> usuarioIds, Long usuarioId) {
        if (usuarioId != null) {
            usuarioIds.add(usuarioId);
        }
    }

    private static String nombreDe(Map<Long, String> nombres, Long usuarioId) {
        String nombre = usuarioId == null ? null : nombres.get(usuarioId);
        return nombre == null ? "" : nombre;
    }

    private static Map<String, String> crearCabecera(int cantidad, boolean hayMas, long ultimo) {
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put("cantidad", Integer.toString(cantidad));
        campos.put("hayMas", Boolean.toString(hayMas));
        campos.put("ultimoEventoId", Long.toString(ultimo));
        return campos;
    }

    private static long leerEventoPosterior(Mensaje peticion) {
        for (String campo : peticion.getCampos().keySet()) {
            if (!Mensaje.CAMPO_TOKEN.equals(campo) && !"eventoPosterior".equals(campo)) {
                throw new IllegalArgumentException("La consulta contiene campos no válidos.");
            }
        }
        String valor = peticion.getCampo("eventoPosterior");
        if (valor == null) {
            return 0;
        }
        if (!valor.matches("0|[1-9][0-9]{0,18}")) {
            throw new IllegalArgumentException("El evento de referencia no es válido.");
        }
        return Long.parseLong(valor);
    }
}
