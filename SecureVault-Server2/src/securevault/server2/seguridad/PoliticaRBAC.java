package securevault.server2.seguridad;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import securevault.server2.dominio.RolSistema;
import securevault.server2.red.Constantes;

/**
 * Matriz de control de acceso basado en roles (RBAC) ejecutada estrictamente en el Servidor Central.
 */
public final class PoliticaRBAC {

    private static final Set<String> ACCIONES_PUBLICAS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    Constantes.ACCION_GET_PUBLIC_KEY,
                    Constantes.ACCION_LOGIN,
                    Constantes.ACCION_VERIFY_MFA)));

    private static final Map<String, Set<String>> ROLES_POR_ACCION = construirMatriz();

    private PoliticaRBAC() {
    }

    private static Map<String, Set<String>> construirMatriz() {
        Map<String, Set<String>> mapa = new HashMap<>();
        Set<String> todos = conjuntoInmutable(
                RolSistema.OPERADOR, RolSistema.AUTORIZADOR, RolSistema.AUDITOR);

        mapa.put(Constantes.ACCION_LOGOUT, todos);
        mapa.put(Constantes.ACCION_CREAR_ORDEN, conjuntoInmutable(RolSistema.OPERADOR));
        mapa.put(Constantes.ACCION_LISTAR_ORDENES,
                conjuntoInmutable(RolSistema.OPERADOR, RolSistema.AUTORIZADOR));
        mapa.put(Constantes.ACCION_AUTORIZAR_ORDEN, conjuntoInmutable(RolSistema.AUTORIZADOR));
        mapa.put(Constantes.ACCION_RECHAZAR_ORDEN, conjuntoInmutable(RolSistema.AUTORIZADOR));
        mapa.put(Constantes.ACCION_CONSULTAR_BITACORA, conjuntoInmutable(RolSistema.AUDITOR));
        mapa.put(Constantes.ACCION_AUDITAR_BITACORA, conjuntoInmutable(RolSistema.AUDITOR));
        return Collections.unmodifiableMap(mapa);
    }

    private static Set<String> conjuntoInmutable(String... roles) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(roles)));
    }

    public static boolean esAccionPublica(String accion) {
        return accion != null && ACCIONES_PUBLICAS.contains(accion);
    }

    public static boolean esAccionConocida(String accion) {
        return accion != null
                && (ACCIONES_PUBLICAS.contains(accion) || ROLES_POR_ACCION.containsKey(accion));
    }

    public static boolean rolPermitido(String accion, String rol) {
        if (accion == null || rol == null) {
            return false;
        }
        Set<String> permitidos = ROLES_POR_ACCION.get(accion);
        return permitidos != null && permitidos.contains(rol);
    }
}
