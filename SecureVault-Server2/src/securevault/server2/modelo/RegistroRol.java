/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

import securevault.server2.dominio.RolSistema;

/**
 *
 * @author endri
 */
public final class RegistroRol {

    private final int idRol;
    private final RolSistema nombre;
    private final String descripcion;

    public RegistroRol(int idRol, RolSistema nombre, String descripcion) {
        this.idRol = idRol;
        this.nombre = nombre;
        this.descripcion = descripcion;
    }

    public int getIdRol() {
        return idRol;
    }

    public RolSistema getNombre() {
        return nombre;
    }

    public String getDescripcion() {
        return descripcion;
    }
}
